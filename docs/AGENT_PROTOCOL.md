# Protocole d'échange entre agents (`btcf-task/1`)

Pour les tâches confiées à Cursor, OpenCode ou d'autres sessions, l'intégrateur envoie un objet JSON unique et
l'agent répond par un objet JSON unique. Pas de prose hors des champs prévus : la tâche est lisible par une machine et
le rapport vérifiable.

## Tâche

```json
{ "proto": "btcf-task/1", "id": "T<n>", "from": "<session>", "to": "<agent>",
  "dir": "<seul répertoire où écrire>",
  "goal": "<résultat attendu, une phrase>",
  "inputs": ["<fichiers à lire>"],
  "spec": ["<exigences précises, une par entrée>"],
  "forbid": ["<interdits : autres répertoires, git, dépendances, réseau, mainnet…>"],
  "accept": ["<commandes qui doivent réussir pour que la tâche soit acceptée>"],
  "report": "btcf-report/1" }
```

## Rapport

```json
{ "proto": "btcf-report/1", "id": "T<n>", "status": "done | partial | blocked",
  "files": ["<fichiers créés ou modifiés>"],
  "verified": [ { "cmd": "<commande>", "exit": 0, "summary": "<sortie résumée>" } ],
  "issues": ["<ambiguïtés de spec, limites, ce qui n'a pas été vérifié>"] }
```

Règles : `status: "done"` seulement si toutes les commandes de `accept` ont été exécutées avec un code de sortie 0 ;
toute ambiguïté de `docs/SPEC.md` ou `docs/RPC.md` va dans `issues` au lieu d'être tranchée en silence. L'intégrateur
relit le code, relance `accept` lui-même et décide de l'intégration.
