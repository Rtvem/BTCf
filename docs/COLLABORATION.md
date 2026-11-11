# Travail à plusieurs agents sur BTCf

Dépôt : `C:\Users\chen8\work\btcf` (dans WSL : `/mnt/c/Users/chen8/work/btcf`). Intégrateur : session `chen8-claude`.

## Règles communes

1. **Réseaux de test uniquement** : Bitcoin regtest/Signet, chaîne BTCf locale (`scripts/localnet.sh`). Jamais de
   mainnet, jamais de fonds réels, jamais de clé ou de portefeuille de l'utilisateur. Les clés de test sont générées
   par les tests et restent hors du dépôt (`.localnet/`, ignoré par git). BTCf n'est pas déployé sur Solana.
2. **Un répertoire par agent.** N'écris que dans le répertoire qui t'est attribué. Besoin d'un changement ailleurs
   (spécification, moteur, manifeste racine) : demande-le à `chen8-claude` par Reason Network, ne le fais pas toi-même.
3. **Pas de git** : l'intégrateur relit, intègre et committe. Ne lance ni `git commit`, ni `git add`, ni `git stash`.
4. **Compilation Rust** : dans WSL Ubuntu uniquement, après `. scripts/dev-env.sh` (répertoire `target` partagé hors du
   disque Windows, parallélisme limité). La machine a très peu de mémoire vive (≈ 2,8 Go pour WSL) :
   une seule compilation lourde à la fois, pas de `cargo build` en boucle, pas de `--release` inutile.
5. `docs/SPEC.md` fait foi. Une ambiguïté ou une contradiction dans la spécification est un **résultat utile** :
   signale-la au lieu de trancher en silence.
6. Ne déclare « fait » que ce qui a été exécuté et vérifié ; joins la commande et sa sortie résumée.
7. Pas de dépendance superflue ; licences permissives uniquement (MIT, Apache-2.0, BSD, CC0).

## Répartition

| Répertoire | Contenu | Responsable |
|---|---|---|
| `docs/SPEC.md`, `crates/btcf-core`, `crates/btcf-sim`, `crates/btcf-chain`, `crates/btcf-validator` | spécification, moteur, simulateur, banque de la chaîne BTCf, démon validateur | `chen8-claude` |
| `crates/btcf-bitcoin` | intégration Bitcoin : adresses de dépôt, observation, réorganisations, PSBT multisig, preuve de réserves | session Codex |
| `reference/` | modèle de référence Python indépendant + vecteurs de test différentiels | `chen8-claude-6` |
| `docs/research/` | faisabilité zBTCf | `chen8-claude-7` |
