# API JSON-RPC du nœud BTCf

JSON-RPC 2.0 sur HTTP `POST /` (port par défaut 8899, comme Solana). Les méthodes sans préfixe reprennent les noms et
les formes de réponse de l'API Solana, pour que les bibliothèques Solana existantes puissent parler au nœud ; les
méthodes `btcf_*` exposent l'état monétaire. Clés et signatures en base58, transactions en base64 (format filaire
Solana « legacy »).

Unités : tous les montants BTCf sont en **fsat** (1 BTCf = 10⁸ fsat), les montants BTC en **sats**, les sBTCf en parts
(8 décimales). Les entiers qui peuvent dépasser 2⁵³ (`acc_supply_seconds`) sont des chaînes décimales.

Niveaux de confirmation : un bloc n'existe pour le RPC qu'une fois **finalisé** par le quorum de la fédération
(certificat de `q = floor(2n/3)+1` signatures). `confirmationStatus` vaut donc toujours `"finalized"` ; une transaction
acceptée mais pas encore dans un bloc finalisé n'a pas de statut (`null`).

## Méthodes compatibles Solana

| Méthode | Paramètres | Résultat |
|---|---|---|
| `getHealth` | — | `"ok"` |
| `getVersion` | — | `{ "solana-core": "btcf-<version>", "feature-set": 0 }` |
| `getGenesisHash` | — | base58 |
| `getSlot` / `getBlockHeight` | — | entier (dernier bloc finalisé) |
| `getLatestBlockhash` | — | `{ context: {slot}, value: { blockhash, lastValidBlockHeight } }` |
| `getBalance` | `pubkey` | `{ context: {slot}, value: <fsat BTCf> }` |
| `getMinimumBalanceForRentExemption` | `size` | `0` (pas de loyer) |
| `getFeeForMessage` | `message base64` | `{ context, value: <fsat> }` |
| `sendTransaction` | `tx base64`, `{ encoding: "base64" }` | signature base58 ; erreur `-32002` avec le motif si la transaction est rejetée |
| `getSignatureStatuses` | `[signatures]` | `{ context, value: [ { slot, confirmations: null, err, confirmationStatus: "finalized" } \| null ] }` ; une transaction retirée du mempool sans inclusion (frais devenu impayable, blockhash expiré) donne `{ slot: null, err: "<motif>", confirmationStatus: "dropped" }`, définitif sauf renvoi |
| `getTransaction` | `signature` | `{ slot, blockTime, meta: { fee, err, logMessages }, transaction: { signatures, accounts } }` ou `null` |
| `getSignaturesForAddress` | `pubkey`, `{ limit? }` | `[ { signature, slot, err, blockTime } ]`, du plus récent au plus ancien |
| `getBlock` | `slot` | `{ slot, blockhash, previousBlockhash, parentSlot, blockTime, producer, stateHash, round, commitSignatures, signatures: [...] }` ou `null` ; `round` et `commitSignatures` valent `null` quand le certificat du bloc n'est pas conservé (seuls le sont ceux des points de contrôle, tous les 32 blocs, des changements de validateurs et du dernier bloc : un bloc certifié rend finaux ses ancêtres) |

`err` vaut `null` en cas de succès, sinon le motif d'échec (texte) ; une transaction incluse mais en échec a payé ses
frais.

**Lots.** Un corps peut être un tableau d'appels (lot JSON-RPC 2.0, au plus 4 Mo) : la réponse est le tableau des
réponses, dans le même ordre. Pour envoyer beaucoup de transactions, un lot de `sendTransaction` évite une requête
HTTP par transaction ; leurs signatures sont vérifiées en parallèle avant d'atteindre le nœud. Chaque appel du lot
réussit ou échoue seul.

```json
[{"jsonrpc":"2.0","id":1,"method":"sendTransaction","params":["<tx base64>",{"encoding":"base64"}]},
 {"jsonrpc":"2.0","id":2,"method":"sendTransaction","params":["<tx base64>",{"encoding":"base64"}]}]
```

## Méthodes BTCf

| Méthode | Résultat |
|---|---|
| `btcf_getAccount(pubkey)` | `{ btcf, sbtcf, sbtcfValue }` (`sbtcfValue` = valeur des parts en fsat au prix courant) |
| `btcf_getLedger` | voir ci-dessous |
| `btcf_getValidators` | `[ { pubkey, active, points, unclaimed } ]` |
| `btcf_getRedeems` | `[ { id, owner, payoutSats, scriptPubkey (hex) } ]` rachats en attente de paiement Bitcoin |
| `btcf_getTickets(owner?)` | `[ { id, owner, assets, unlockTs } ]` tickets de sortie du staking |
| `btcf_getFees` | `{ feePerSignature, mintFeeBps, redeemFeeBps, minDepositSats, minRedeemSats, minStake, unbondingSeconds, btcConfirmations, btcWithdrawalFeeSats, btcFeeRateSatVb }` : `btcWithdrawalFeeSats` est le frais de minage d'un rachat à une entrée avec mémo (`OP_RETURN` de l'identifiant) et monnaie rendue, payé par le multisig actuel ; il suit le poids de la transaction (`btcFeeRateSatVb` sats par vbyte, avec un minimum configuré) |
| `btcf_getDepositAddress(pubkey)` | `{ address, opReturn (hex), network, confirmations, minDepositSats }` : comment émettre vers `pubkey` (SPEC §8). Une transaction Bitcoin paie `address` (l'adresse de réserve, la même pour tous ; celle du multisig cible pendant un déplacement) et porte `opReturn` (les 32 octets du compte) dans une sortie `OP_RETURN` |
| `btcf_getBitcoinTxStatus(txid)` | `{ used }` : la chaîne a-t-elle déjà enregistré cette transaction Bitcoin pour un règlement, un déplacement ou une fusion de la réserve ? Une transaction n'en justifie qu'un |
| `btcf_getReserve` | `{ address, network, threshold, signers, custody, rotation, retired, validators, totalSats, committedSats, freeSats }` : `address` est l'adresse où émettre (celle du multisig cible pendant un déplacement) ; `custody` et `rotation` (ou `null`) décrivent chacun un multisig `{ threshold, keys, hash, address }`, `retired` la liste des multisigs quittés (au plus 4, le plus récent d'abord) ; `validators` liste `{ pubkey, bitcoinKey }` des validateurs actifs |
| `btcf_getNetwork` | `{ slot, timestamp, validators, quorum, producer, finalityMs, firstBlock, snapshotBase }` : `firstBlock` est le plus ancien bloc que le nœud peut servir (1 sauf nœud élagué ou démarré d’un instantané), `snapshotBase` la hauteur du dernier instantané d’état |

`btcf_getLedger` :

```json
{ "reserveTotal": 0, "reserveCommitted": 0, "reserveFree": 0, "supply": 0, "pending": 0, "supplyEffective": 0,
  "liquid": 0, "poolAssets": 0, "poolShares": 0, "unvestedRewards": 0, "unbondingTotal": 0,
  "validatorUnclaimed": 0, "epoch": 0, "epochStartTs": 0, "epochEndTs": 0, "vestEndTs": 0,
  "accSupplySeconds": "0", "coverage": { "sats": 0, "fsat": 0 }, "sharePrice": { "assets": 1000000, "shares": 1000000 },
  "annualRate": "4%", "validatorShare": "25%", "stakerShare": "75%" }
```

`coverage` est la fraction exacte `P = R / S_eff` (sats par fsat ; 1 signifie 1 BTCf = 1 BTC).

## Construire une transaction

Instructions des deux programmes intégrés (`crates/btcf-runtime/src/instruction.rs`) : données encodées en bincode
d'un enum Rust (indice de variante `u32` little-endian, puis les champs ; `u64` LE, `Vec<u8>` préfixé par sa longueur
`u64` LE, `[u8; 32]` brut).

| Programme | Adresse | (32 octets ASCII) |
|---|---|---|
| token | `5TvRzd7wkRxYvLckMPTos8Vcs5qpekxCTVMbisfWw1iN` | `BTCf-token-program-v1___________` |
| bank | `5TvRzd7uJuDyhmP1nXNryEthggqRcaWqAWmnQkZEPWSa` | `BTCf-bank-program-v1____________` |

Encodages de référence de chaque instruction et d'une transaction signée complète : `docs/instruction-vectors.json`
(figés par `crates/btcf-runtime/tests/golden.rs`).

`TokenInstruction` : `0 Transfer { amount }`, `1 TransferShares { amount }` — comptes `[from (signataire, écriture), to (écriture)]`.

`BankInstruction` (comptes entre crochets) : `0 Deposit` (fédération), `1 RequestRedeem { amount, min_sats_out,
script_pubkey }` `[owner]`, `2 SettleRedeem` (fédération), `3 RefundRedeem` (fédération), `4 Stake { amount,
min_shares_out }` `[owner]`, `5 RequestUnstake { shares, min_assets_out }` `[owner]`, `6 ClaimUnstake { ticket }`
`[owner]`, `7 ClaimValidatorRewards` `[validator]`, `8 AdvanceEpoch` `[]`, `9 WriteDownReserve`, `10 WriteUpReserve`,
`11 SetValidators` (fédération), `12 AttestDeposit { txid, vout, sats }` `[recipient, validator]`, `13 AttestSettle { id,
btc_txid }` `[validator]`, `14 Join` `[account]`, `15 DeclareSigner { key }` `[account]`, `16 Check { hash }` `[account]`,
`17 Leave` `[account]`, `18 RegisterPqKey { key }` `[account]`, `19 AttestRotation { btc_txid, fee_sats, target }`
`[validator]`, `20 AttestConsolidation { btc_txid, fee_sats }` `[validator]`, `21 AttestRefund { id }` `[validator]`.

Frais réseau : `feePerSignature × nombre de signatures`, en fsat, payés par le premier signataire (qui peut être un
sponsor différent du titulaire des fonds). Les opérations de la fédération, `ClaimValidatorRewards` et `AdvanceEpoch`
sont gratuites. `AdvanceEpoch` est conservée pour compatibilité : chaque bloc clôt lui-même les époques échues.
