# BTCf

Prototype de recherche d'un actif adossé à une réserve de bitcoins : 1 BTCf est une part d'une réserve BTC sous
séquestre multisignature d'une fédération de validateurs, avec une émission de 4 % par an (au plus) répartie entre
validateurs (25 %) et stakers (75 %).

> **Non audité. Réseaux de test uniquement** (Bitcoin regtest/Signet, chaîne BTCf locale). Aucune clé ni aucun fonds réel.

`docs/SPEC.md` (v0.3) fait foi pour la politique monétaire. BTCf est sa propre chaîne : Solana en est le modèle
d'exécution (comptes, transactions atomiques, créneaux), pas un réseau hôte.

## Contenu

| Chemin | Rôle |
|---|---|
| `docs/SPEC.md` | spécification monétaire : unités, constantes, état, conversion, émission, staking, invariants |
| `crates/btcf-core` | moteur monétaire `no_std`, sans dépendance, entiers vérifiés uniquement |
| `crates/btcf-chain` | banque de la chaîne : fédération, quorum `floor(2n/3)+1`, points, registres des rachats, tickets de sortie, soldes des validateurs et dépôts Bitcoin crédités (un `(txid, vout)` au plus une fois) |
| `crates/btcf-bitcoin` | intégration Bitcoin : adresses de dépôt P2WSH, observateur avec réorganisations, PSBT multisig de retrait (voir son `README.md` et `VALIDATION.md`) |
| `crates/btcf-sim` | simulateur économique (`scripts/sim.sh`) |
| `reference/` | modèle de référence Python indépendant et vecteurs de test différentiels (`vectors/FORMAT.md`, `NOTES.md`) |

## Vérifier

Dans WSL/Linux (la machine de développement a peu de mémoire : une seule compilation à la fois) :

```sh
. scripts/dev-env.sh
scripts/test-core.sh --workspace            # tous les tests Rust ; journal complet dans .logs/
python3 reference/test_ref.py               # modèle Python contre ses vecteurs, invariants
python3 reference/gen_vectors.py --check    # les vecteurs versionnés sont à jour

# Jeu différentiel complet (26 séquences par profil, ≈ 28 Mo, hors du dépôt)
python3 reference/gen_vectors.py --sequences 26 --out /tmp/btcf-vectors-full
BTCF_VECTORS_DIR=/tmp/btcf-vectors-full scripts/test-core.sh -p btcf-chain --test vectors -- --nocapture
```

Le test d'intégration `btcf-bitcoin` démarre un `bitcoind` regtest isolé
(`crates/btcf-bitcoin/install-bitcoin.sh`) ; sans `bitcoind`, il affiche SKIP.

## État vérifié (v0.1.0, 11/11/2026)

- `cargo test --workspace` : 54 tests, 0 échec, 0 avertissement (moteur, propriétés et invariants, banque,
  simulateur, Bitcoin unitaire et regtest).
- Différentiel Rust ↔ Python : les 6 800 étapes des vecteurs versionnés et les 44 200 étapes du jeu complet
  (10 profils, dont `u64_edges`, `caps`, `chaos`) donnent le même résultat, la même erreur et le même état complet,
  bit à bit ; la banque vérifie ses invariants après chaque étape réussie.
- Le test différentiel détecte une mutation d'un satoshi (arrondi des frais de rachat).

## Écarts connus

- Noms d'erreurs : le modèle Python distingue `ZeroMint` (dépôt, remboursement), `ZeroShares` (stake) et
  `EpochNotEnded`, là où le moteur Rust renvoie `ZeroAmount` et `EpochNotOver`. La correspondance est explicite dans
  `crates/btcf-chain/tests/vectors.rs` ; `reference/vectors/FORMAT.md` les présente à tort comme des noms du moteur Rust.
- Les vecteurs ne contiennent pas d'identifiant de dépôt Bitcoin : le test en dérive un unique par étape.
  Le refus d'un double crédit est couvert par les tests unitaires de `btcf-chain`.
- Pas encore écrits : le démon validateur (`crates/btcf-validator`), l'enveloppe de transactions de la chaîne
  (signatures, transferts de jetons), `docs/THREAT_MODEL.md`. Pas de slashing en v0 (SPEC §7).

## Licence

MIT OR Apache-2.0.
