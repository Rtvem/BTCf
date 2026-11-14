# CLI BTCf — guide utilisateur

`btcf-node` crée un réseau de test local et exécute les nœuds validateurs. `btcf` est le portefeuille et l'outil d'inspection ; il parle au nœud en JSON-RPC (voir `docs/RPC.md`).

## Prérequis

- Rust et Cargo, pour compiler `btcf-node` et `btcf`.
- Réseau local de test uniquement : jamais mainnet.
- Clés de test uniquement ; `.localnet/` est ignoré par git.
- Protocole non audité.

Le côté Bitcoin (pont) n'accepte que regtest ou Signet.

## Lancer un réseau local

```sh
scripts/localnet.sh start
scripts/localnet.sh stop
scripts/localnet.sh status
scripts/localnet.sh reset   # arrête les nœuds et efface .localnet/
```

`start` exécute `btcf-node genesis --validators 4 --out .localnet`, puis quatre processus `btcf-node run`.
Si `bitcoind` est installé, il lance aussi un nœud regtest isolé dans `.localnet/bitcoind`, crée la clé Bitcoin de
chaque validateur (`btcf-bridge init`, qui l'inscrit dans `genesis.json` : c'est le premier multisig de la caisse),
écrit `.localnet/bridge.json` (réseau, 2 confirmations, frais de minage ; `--start-height N` pour Signet, où les ponts
ne lisent pas la chaîne depuis l'origine) et lance un pont par validateur. L’interface est alors
`http://127.0.0.1:8899/`. Sans `bitcoind`, la chaîne démarre quand même, mais aucun dépôt ni rachat Bitcoin n’est possible.

| Nœud | RPC | P2P | Journal |
|---|---|---|---|
| v0 | 127.0.0.1:8899 | 127.0.0.1:9100 | `.localnet/v0/node.log` |
| v1 | 127.0.0.1:8900 | 127.0.0.1:9101 | `.localnet/v1/node.log` |
| v2 | 127.0.0.1:8901 | 127.0.0.1:9102 | `.localnet/v2/node.log` |
| v3 | 127.0.0.1:8902 | 127.0.0.1:9103 | `.localnet/v3/node.log` |

Équivalent manuel :

```sh
btcf-node genesis --validators 4 --out .localnet
btcf-node run --dir .localnet/v0 --genesis .localnet/genesis.json \
  --p2p 127.0.0.1:9100 --peer 127.0.0.1:9101 --peer 127.0.0.1:9102 \
  --peer 127.0.0.1:9103 --rpc 127.0.0.1:8899
```

`genesis` génère des clés neuves, écrit `.localnet/vN/identity.json` et `.localnet/genesis.json`, puis affiche le hash de genèse et les clés publiques des validateurs.

| Option `genesis` | Défaut | Rôle |
|---|---|---|
| `--validators N` | 4 | nombre de validateurs, de 1 à 100 |
| `--out DIR` | `.localnet` | répertoire de sortie |
| `--fee N` | 1000 | frais réseau par signature, en fsat |

| Option `run` | Défaut | Rôle |
|---|---|---|
| `--dir DIR` | requis | répertoire du nœud (`identity.json`, `data/`) |
| `--genesis FILE` | `<dir>/../genesis.json` | fichier de genèse |
| `--p2p ADDR` | requis | adresse d'écoute P2P |
| `--peer ADDR` | — | pair à contacter, répétable |
| `--rpc ADDR` | désactivé | adresse d'écoute JSON-RPC |
| `--web DIR` | désactivé | fichiers statiques servis par le nœud |
| `--bridge FILE` | désactivé | configuration Bitcoin du pont (`btcf_getDepositAddress`, `btcf_getReserve`) |
| `--block-ms N` | 100 | pause après un bloc finalisé avant la hauteur suivante, quand des transactions attendent |
| `--idle-block-ms N` | 60000 | au plus un bloc vide par intervalle quand la chaîne est inactive (0 : un bloc tous les `--block-ms`) |
| `--prune` | désactivé | efface du journal les blocs antérieurs au dernier instantané |
| `--archive` | désactivé | pas d’instantané : rejoue toute l’histoire au démarrage et indexe chaque transaction |
| `--trust-block H:HASH` | — | nœud neuf : télécharge auprès des pairs l’instantané du bloc `H` (multiple de 1024) dont le hash est `HASH` |

Variable d’environnement `BTCF_TRACE` (toute valeur) : une ligne par bloc finalisé sur la sortie d’erreur (nombre de
transactions, tour, durée de la hauteur et de l’application, taille du mempool), pour mesurer le débit.

### Pont Bitcoin (`btcf-bridge`)

```sh
btcf-bridge init --dir .localnet [--network regtest] [--confirmations 2] \
  [--min-deposit 10000] [--withdrawal-fee 1000] [--fee-rate 2] [--max-reserve-utxos 0] [--start-height 0]
btcf-bridge run --dir .localnet/v0 --config .localnet/bridge.json \
  --node http://127.0.0.1:8899 [--node URL]... \
  --bitcoind http://127.0.0.1:18443 --rpcuser USER --rpcpassword PASS \
  --listen 127.0.0.1:9200 [--peer http://127.0.0.1:9201]... [--poll-ms 1000]
```

| Option `btcf-bridge init` | Défaut | Rôle |
|---|---|---|
| `--dir DIR` | `.localnet` | répertoire généré par `btcf-node genesis` (`genesis.json`, `vN/`) |
| `--network NET` | `regtest` | réseau Bitcoin accepté (`regtest` ou `signet`) |
| `--confirmations N` | `2` | confirmations Bitcoin exigées avant attestation |
| `--min-deposit N` | `10000` | dépôt minimal, en sats |
| `--withdrawal-fee N` | `1000` | frais de retrait minimaux, en sats |
| `--fee-rate N` | `2` | taux de frais cible en sat/vB (au moins 1 ; le même sur tous les ponts, comme `--withdrawal-fee`) |
| `--max-reserve-utxos N` | `0` | nombre d’UTXO de la caisse au-delà duquel les ponts les fusionnent (`0` : automatique, ce qu’une transaction standard à deux sorties peut dépenser ; une valeur plus grande est ramenée à ce plafond) |
| `--start-height N` | `0` | hauteur Bitcoin de départ (utile sur Signet) |

| Option `btcf-bridge run` | Défaut | Rôle |
|---|---|---|
| `--dir DIR` | requis | répertoire du pont (`bitcoin.key`, `bridge-state.json`) |
| `--config FILE` | requis | chemin vers `bridge.json` |
| `--node URL` | requis | URL JSON-RPC du nœud BTCf local, répétable (au moins une) |
| `--bitcoind URL` | requis | URL JSON-RPC de `bitcoind` |
| `--rpcuser USER` / `--rpcpassword PASS` | requis | identifiants RPC de `bitcoind` |
| `--listen ADDR` | requis | adresse d’écoute JSON-RPC du pont (`bridge_*`) |
| `--peer URL` | — | URL d’un pont pair, répétable |
| `--poll-ms N` | `1000` | période de scrutation du pont, en ms |

### Instantanés d’état

Comme Kaspa, un nœud ne recharge pas toute l’histoire. Tous les 1024 blocs, il écrit l’état qui suit le bloc dans
`data/snapshots/HAUTEUR.snap` (écriture atomique, les deux derniers sont gardés). Au redémarrage, il charge le plus
récent qui se vérifie, puis ne rejoue que les blocs suivants. Les blocs plus anciens restent sur disque et sont relus
à la demande (`getBlock`, `getTransaction`) ; ils ne sont plus en mémoire.

Un instantané est vérifié avant usage : son état, une fois le scellement du bloc annulé, doit donner le `stateHash`
de l’en-tête, et le resceller doit redonner l’instantané. L’état entier est ainsi lié au hash du bloc. Un fichier
modifié, tronqué ou d’une autre chaîne est ignoré : le nœud prend le précédent, ou rejoue depuis la genèse.

`--prune` tronque le journal à chaque instantané : le disque ne garde que l’état et les blocs récents. Un nœud élagué
ne sert plus les anciens blocs ni l’historique des transactions plus anciennes ; il peut toujours valider.

Démarrer un nœud neuf sans rejouer l’histoire : demander à un opérateur de confiance le hash d’un bloc multiple de
1024 (`getBlock`), puis

```sh
btcf-node run --dir .localnet/obs --genesis .localnet/genesis.json --p2p 127.0.0.1:9110 \
  --peer 127.0.0.1:9100 --trust-block 1024:HASH
```

Le nœud télécharge l’instantané par morceaux de 4 Mo, vérifie qu’il correspond à `HASH`, puis rattrape les blocs
suivants normalement. C’est une confiance explicite dans ce hash (comme le state sync de Cosmos ou le checkpoint
sync d’Ethereum) : voir `docs/THREAT_MODEL.md`.

Le format du hash d’état a changé (`btcf-state-v3`, hachage incrémental) : un `.localnet` créé avant doit être
effacé (`scripts/localnet.sh reset`).

## Portefeuille

Syntaxe : `btcf [--url URL] COMMANDE`. L'URL par défaut est `http://127.0.0.1:8899` ; `--url` peut être placé avant la commande.

Les montants BTCf s'écrivent en décimal, avec jusqu'à 8 décimales, et sont convertis exactement en fsat (1 BTCf = 10⁸ fsat). Le RPC expose les montants BTCf en fsat, les montants BTC en sats et les sBTCf en parts.

### `btcf keygen --out FILE`
Crée une paire de clés de test (format JSON Solana) et, à côté, une clé ML-DSA-65 indépendante (`alice.pq.json`, la graine de 32 octets) ; refuse d'écraser un fichier existant.
`btcf keygen --out alice.json`

### `btcf pq-register --key FILE`
Enregistre la clé ML-DSA-65 du compte (post-quantique). La transaction est signée par la nouvelle clé (preuve de possession). Ensuite, toute transaction du compte exige les deux signatures, ed25519 et ML-DSA. Toutes les commandes ci-dessous ajoutent la signature ML-DSA d'elles-mêmes quand `FILE.pq.json` existe et que la clé est enregistrée (`btcf_getAccount` → `postQuantum`). Chaque signature ML-DSA est payée comme une signature.
`btcf pq-register --key alice.json`

### `btcf address --key FILE`
Affiche la clé publique.
`btcf address --key alice.json`

### `btcf join --key FILE`
Verrouille l'équivalent d'un BTC en BTCf. La clé de signature Bitcoin n'est pas demandée. Il faut d'abord `pq-register` : un validateur signe des blocs, il doit être résistant au quantique.
`btcf join --key alice.json`

### `btcf verify --key FILE`
Vérifie le dernier bloc. Compté seulement entre six mois et un an après `join`.
`btcf verify --key alice.json`

### `btcf declare-signer --key FILE --btc-key HEX`
Donne la clé Bitcoin compressée (33 octets) pour le multisig. Refusé avant le droit de vote.
`btcf declare-signer --key alice.json --btc-key 02...`

### `btcf leave --key FILE`
Arrête le validateur et rend la mise.
`btcf leave --key alice.json`

### `btcf mint-info --key FILE [--check-url URL]`
L'adresse du compte existe déjà (`btcf address`). La commande affiche l'adresse de réserve et le `OP_RETURN` à
mettre dans la même transaction Bitcoin. Un UTXO paie la réserve : ce montant est le collatéral. L'autre porte
l'adresse déjà connue. Les validateurs, en voyant cette transaction, émettent les BTCf sur cette chaîne.
L'adresse de réserve est lue sur la chaîne : c'est le multisig des validateurs actifs, et elle change quand ils
changent. Il faut donc la redemander avant chaque émission. `--check-url` la compare avec le nœud d'un autre validateur.
`btcf mint-info --key alice.json --check-url http://127.0.0.1:8901`

### `btcf balance (--key FILE | PUBKEY)`
Affiche le solde BTCf, les parts sBTCf et leur valeur.
`btcf balance --key alice.json`

### `btcf transfer --key FILE --to PUBKEY --amount BTCF [--sponsor FILE]`
Envoie des BTCf ; avec `--sponsor`, le sponsor signe en premier et paie les frais.
`btcf transfer --key alice.json --to 7xKX... --amount 1.25`

### `btcf stake --key FILE --amount BTCF`
Convertit des BTCf en parts sBTCf.
`btcf stake --key alice.json --amount 10`

### `btcf unstake --key FILE --shares N`
Convertit des parts sBTCf en ticket de sortie (unbonding).
`btcf unstake --key alice.json --shares 100000000`

### `btcf claim --key FILE --ticket ID`
Réclame un ticket après l'unbonding et le convertit en BTCf.
`btcf claim --key alice.json --ticket 3`

### `btcf redeem --key FILE --amount BTCF (--address ADRESSE | --script HEX)`
Commande de rachat. Le message porte l'adresse Bitcoin (`--address`, ou directement le `scriptPubKey` en hexadécimal via `--script`) où la caisse doit envoyer. La transaction paie le frais normal du réseau. Si la majorité des validateurs la voit, ils envoient les BTC.
`btcf redeem --key alice.json --amount 0.5 --address bcrt1q...`

### `btcf claim-rewards --key FILE`
Réclame les récompenses et frais du validateur ; gratuit.
`btcf claim-rewards --key alice.json`

### `btcf ledger`
Affiche l'état monétaire (réserve, masse, pool, époque, couverture, prix de part, rendements).
`btcf ledger`

### `btcf network`
Affiche slot, horodatage, validateurs, quorum, producteur et `finalityMs`.
`btcf network`

### `btcf validators`
Affiche `pubkey`, `active`, `points` et `unclaimed` par validateur.
`btcf validators`

### `btcf redeems`
Liste les rachats en attente de paiement Bitcoin.
`btcf redeems`

### `btcf fees`
Affiche le barème : `feePerSignature`, `mintFeeBps`, `redeemFeeBps`, minimums, unbonding, confirmations.
`btcf fees`

### `btcf tickets [PUBKEY]`
Liste les tickets de sortie, éventuellement filtrés par propriétaire.
`btcf tickets 7xKX...`

### `btcf tx SIG`
Affiche une transaction (slot, blockTime, frais, erreur, logs, signatures).
`btcf tx 5V...`

### `btcf history PUBKEY`
Liste les signatures d'une adresse, de la plus récente à la plus ancienne.
`btcf history 7xKX...`

## Opérations de la fédération de test

Les identités des validateurs sont dans `.localnet/vN/identity.json`. Une opération de fédération exige 3 signatures sur 4 ; `--keys` prend une liste de fichiers séparés par des virgules.

### `btcf fed-deposit --keys F1,F2,F3 --to PUBKEY --txid HEX --vout N --sats N`
Crédite en BTCf un dépôt Bitcoin ; `--txid` est le txid Bitcoin de 32 octets en hexadécimal, dans l'ordre affiché par les outils Bitcoin (`bitcoin-cli`), `--vout` l'indice de sortie, `--sats` le montant en sats.

```sh
btcf fed-deposit --keys .localnet/v0/identity.json,.localnet/v1/identity.json,.localnet/v2/identity.json \
  --to 7xKX... --txid 0123...ef --vout 0 --sats 100000
```

### `btcf fed-settle --keys F1,F2,F3 --id N --btc-txid HEX`
Marque un rachat comme payé, avec le txid Bitcoin du paiement.

```sh
btcf fed-settle --keys .localnet/v0/identity.json,.localnet/v1/identity.json,.localnet/v2/identity.json \
  --id 0 --btc-txid 0123...ef
```

### `btcf fed-refund --keys F1,F2,F3 --id N`
Rembourse un rachat en attente ; le propriétaire est retrouvé via `btcf_getRedeems`.

```sh
btcf fed-refund --keys .localnet/v0/identity.json,.localnet/v1/identity.json,.localnet/v2/identity.json --id 0
```

Ces opérations de fédération sont gratuites.

## Mesurer la latence

### `btcf bench --key FILE --to PUBKEY --count N`
Envoie `N` transferts (montants de 1 à N fsat) et mesure deux durées :

- **transmission** : de l'envoi à l'acceptation par le nœud ;
- **finalité** : de l'envoi à la finalisation.

```sh
btcf bench --key alice.json --to 7xKX... --count 100
```

Le résultat donne les percentiles p50 et p95 de chaque durée. Avec la finalité BFT, la confirmation est la finalité : un bloc n'existe qu'une fois certifié par le quorum (`q = floor(2n/3)+1` signatures, soit 3 sur 4), donc `confirmationStatus` vaut toujours `"finalized"` ; une transaction acceptée mais pas encore dans un bloc finalisé n'a pas de statut. Chaque commande qui envoie une transaction affiche aussi le temps d'acceptation et le temps de finalisation.

## Frais

Les frais réseau valent `feePerSignature × nombre de signatures`, en fsat, et sont payés en BTCf par le premier signataire. Ce premier signataire peut être un sponsor différent du titulaire des fonds (`transfer --sponsor`).

Sont gratuites : les opérations de la fédération (`fed-deposit`, `fed-settle`, `fed-refund`) et `claim-rewards`. L'émission journalière n'a besoin d'aucune transaction : le premier bloc de chaque jour la verse. Les autres opérations paient les frais réseau ; une transaction finalisée mais en échec paie quand même ses frais. `btcf fees` affiche le barème courant.

## Avertissements

- Clés de test uniquement : ne jamais réutiliser ces clés ailleurs.
- `.localnet/` est ignoré par git ; ne pas versionner les clés.
- Jamais mainnet : réseau local de test seulement.
- Protocole non audité.