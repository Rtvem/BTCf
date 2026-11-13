# Vecteurs de test BTCf — format `btcf-vectors/2` (SPEC v0.4)

Fichiers générés par `reference/gen_vectors.py` (ne pas modifier à la main ; `python gen_vectors.py --check` vérifie
qu'ils sont à jour). Un fichier par profil : `vectors/<profil>.json`. `MANIFEST.json` donne l'empreinte SHA-256 et les
statistiques de chaque fichier.

## Règle d'encodage

**Tout entier est une chaîne décimale** (`"123"`, `"-5"`), y compris les horodatages, identifiants et clés d'objets.
Les seules valeurs JSON non-chaînes sont les objets et les tableaux.

## Fichier

```
{ "format": "btcf-vectors/2", "spec": "0.4", "profile": "<nom>",
  "constants": { RATE_DEN, EPOCH_RATE_NUM, EPOCH_SECONDS, VALIDATOR_SHARE_BPS, BPS_DEN, VIRTUAL_SHARES,
                 VIRTUAL_ASSETS, MAX_VALIDATORS, MIN_SUPPLY, MAX_RESERVE_SATS, MAX_SUPPLY },
  "sequences": [ <séquence>, … ] }
```

## Séquence

```
{ "name": "<profil>-<index>", "seed": "<u64>", "genesis_ts": "<i64>",
  "config": { mint_fee_bps, redeem_fee_bps, min_redeem_sats, min_deposit_sats, min_stake, unbonding_seconds },
  "validators": [ "<id>", … ],          identifiants opaques (u64) des validateurs actifs à la genèse
  "initial_state": <état>,
  "steps": [ <étape>, … ] }
```

## Étape

Succès : `{ "op": <opération>, "ok": <résultat>, "state": <état après l'opération> }`
Échec  : `{ "op": <opération>, "error": "<NomErreur>" }` — l'état est alors **inchangé** (atomicité, SPEC §3.1).

## Opérations

`now` est l'horodatage **brut** de l'appel (il peut reculer : SPEC §3.1, horloge monotone). Il est présent dans toutes
les opérations, même celles qui ne s'en servent pas.

| `op` | champs | touche l'état (§3.1) | résultat `ok` |
|---|---|---|---|
| `deposit` | `sats`, `attesters[]` | oui | `minted`, `fee` |
| `request_redeem` | `amount` (fsat brûlés), `min_sats_out` | oui | `id`, `payout`, `fee` |
| `refund_redeem` | `id`, `attesters[]` | oui | `minted`, `payout` |
| `stake` | `amount` (fsat) | oui | `shares` |
| `request_unstake` | `shares` | oui | `id`, `amount`, `unlock`, `burned` |
| `accrue` | — (lecture de cours, `touch(now)` seul) | oui | (vide) |
| `settle_redeem` | `id`, `attesters[]` | non | `payout` |
| `claim_unstake` | `id` (compare `now` brut à `unlock`) | non | `amount` |
| `claim_validator` | `validator` (retire tout son solde) | non | `amount` |
| `write_down_reserve` | `sats`, `attesters[]` | non | (vide) |
| `write_up_reserve` | `sats`, `attesters[]` | non | (vide) |
| `set_validators` | `validators[]`, `attesters[]` | non | (vide) |
| `advance_epoch` | — | — | `pending` (à la fin d'époque), `emission` (E, après troncature), `validator_paid` (Σ pay_i), `staker_emitted` (E_s émis, ou 0), `points{}` (points utilisés), `payouts{}` |

## Couche appelant et moteur

Le moteur (SPEC §3-6) ne connaît ni attestants, ni quorum, ni registres. Le modèle tient ces éléments dans une couche
appelant dont les contrôles passent **toujours avant** ceux du moteur :

1. attestations : doublon → `DuplicateAttester` ; attestant non actif → `UnknownValidator` ;
   moins de `q = floor(2n/3) + 1` → `QuorumNotReached` (dans cet ordre) ;
2. registres : `UnknownRedeem` (`settle_redeem`, `refund_redeem`), `UnknownTicket` (`claim_unstake`),
   `UnknownValidator` (`claim_validator`), `DuplicateValidator` (`set_validators`) ;
3. puis seulement le moteur.

Registres : les identifiants de rachat et de ticket sont deux compteurs partant de 0, incrémentés à chaque demande
réussie. `redeems{id: payout}`, `tickets{id: [montant, unlock]}`, `validator_balances{id: fsat}`.
Points : +1 à chaque attestant d'un `deposit`, `settle_redeem`, `write_down_reserve`, `write_up_reserve`,
`set_validators` **réussi** (pas `refund_redeem`). `set_validators` : les conservés gardent leurs points, les nouveaux
partent de 0. `advance_epoch` utilise les points de l'état précédent (rappelés dans `ok.points`) puis les remet à 0.

Le modèle ne tient pas de soldes par utilisateur : `request_redeem` et `stake` exigent `amount ≤ liquid`,
`request_unstake` exige `shares ≤ pool_shares`.

## Erreurs

| Nom dans les vecteurs | Couche | Remarque |
|---|---|---|
| `DuplicateAttester`, `QuorumNotReached`, `UnknownRedeem`, `UnknownTicket`, `DuplicateValidator` | appelant | |
| `UnknownValidator` | appelant | attestant non actif, ou `claim_validator` d'un inconnu |
| `NothingToClaim` | appelant ou moteur | `claim_validator` d'un solde nul |
| `TooManyValidators` | moteur | `set_validators` avec plus de 100 validateurs |
| `InsufficientReserve` | moteur | `write_down_reserve(x > R)` : **nom non donné par la SPEC** (à faire correspondre) |
| `Overflow`, `EpochAdvanceRequired`, `EpochNotEnded`, `ZeroAmount`, `BelowMinimum`, `ReserveEmpty`, `ZeroMint`, `InsufficientLiquid`, `SlippageExceeded`, `BelowSupplyFloor`, `ReserveCapExceeded`, `SupplyCapExceeded`, `ZeroShares`, `InsufficientShares`, `StillLocked` | moteur | noms du moteur Rust |

Jamais produites par le modèle : `InvalidParams` (les configurations des vecteurs sont valides),
`InsufficientUnbonding`, `InsufficientCommitted`, `AccountingViolation` (inatteignables quand les registres sont tenus).

## État

Champs de SPEC §3 : `reserve_total`, `reserve_committed`, `supply`, `pool_assets`, `pool_shares`, `unvested_rewards`,
`vest_last_ts`, `vest_end_ts`, `unbonding_total`, `validator_unclaimed`, `epoch`, `epoch_start_ts`,
`acc_supply_seconds`, `last_accrual_ts`.

Dérivés (redondants) : `reserve_free` (R), `pending` et `supply_eff` (S + pending) **à `last_accrual_ts`**, `liquid`.

Couche appelant : `validator_points`, `validator_balances`, `redeems`, `tickets`, `next_redeem_id`, `next_ticket_id`.

## Profils

| Profil | Ce qu'il vise |
|---|---|
| `normal` | montants réalistes, 4 validateurs, époques avancées à l'heure |
| `tiny` | montants de 1 à quelques unités, minimums à 1, frais non nuls : arrondis |
| `u64_edges` | montants proches de 2^63 et 2^64 : `Overflow`, plafonds (cas où l'ordre Overflow/plafond est ambigu, NOTES.md) |
| `caps` | `MAX_RESERVE_SATS` et `MAX_SUPPLY` atteints (via dépréciation puis dépôts), émission tronquée |
| `reserve_adjust` | `write_down_reserve` / `write_up_reserve`, y compris dépréciation totale (`ReserveEmpty`) |
| `empty_pool` | pool vidé à répétition : reliquat brûlé, époques sans staker |
| `no_validators` | fédération vide dès la genèse, ou dissoute en cours de séquence |
| `late_epochs` | sauts de plusieurs époques, opérations tentées avant le rattrapage, délais de sortie 0 / 90 j |
| `fees_max` | frais à 1 %, fédérations de 1 à 100, gouvernance fréquente |
| `chaos` | tout mélangé, beaucoup d'opérations invalides et d'horloges qui reculent |

## Ordre des contrôles du modèle (quand plusieurs causes d'erreur coexistent)

- toute opération : couche appelant, puis moteur ;
- opérations qui touchent l'état : `EpochAdvanceRequired` avant tout contrôle de paramètre ;
- `deposit` : `BelowMinimum` → `ReserveEmpty` → `Overflow` (m hors u64) → `ZeroMint` → `Overflow` (R_tot hors u64) →
  `ReserveCapExceeded` → `SupplyCapExceeded` ;
- `request_redeem` : `ZeroAmount` → `InsufficientLiquid` → `BelowMinimum` → `SlippageExceeded` → `BelowSupplyFloor` ;
- `refund_redeem` : `ReserveEmpty` → `Overflow` → `ZeroMint` → `SupplyCapExceeded` ;
- `stake` : `BelowMinimum` → `InsufficientLiquid` → `ZeroShares` ;
- `request_unstake` : `ZeroAmount` → `InsufficientShares` ;
- `claim_unstake` : `StillLocked` si `now < unlock` ;
- `write_up_reserve` : `Overflow` (R_tot hors u64) → `ReserveCapExceeded` ;
- `set_validators` : `TooManyValidators` → `DuplicateValidator`.

Seuls les ordres de `request_redeem` et de `touch` sont fixés par la SPEC ; les autres sont des choix (NOTES.md).
