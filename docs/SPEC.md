# BTCf — Spécification monétaire (v0.4)

> v0.4 (changements par rapport à v0.3) : l'époque dure un **jour** (`EPOCH_SECONDS = 86 400`, taux `EPOCH_RATE_NUM`,
> 365,25 époques par an julien, §2, §5) au lieu d'un mois ; la chaîne clôt elle-même chaque époque échue au début du
> premier bloc qui suit sa fin (§5.2) : personne n'a plus à envoyer `AdvanceEpoch`. Le moteur est inchangé.
>
> v0.3 (changements par rapport à v0.2) : plafonds `MAX_RESERVE_SATS` et `MAX_SUPPLY` (§2, §4.1, §4.2, §4.4),
> émission tronquée au plafond de supply (§5.2), invariant I11 (§9). Motif : sans plafond, un dépôt absurde (proche de
> `u64::MAX`) rendait `S + émission` non représentable et bloquait définitivement le changement d'époque — défaut de
> vivacité trouvé par les tests de propriétés.
>
> v0.2 (changements par rapport à v0.1) : horloge monotone et liste des opérations qui « touchent » l'état (§3.1),
> contrôle `liquid` et plancher de supply `MIN_SUPPLY` au rachat (§4.2), ajustements de réserve votés (§4.4),
> pondération des points en 128 bits (§5.2), cas limites assumés (§10).

> Statut : chaîne indépendante, sans émetteur et sans opérateur. Non audité. Le pont Bitcoin refuse toute autre
> chaîne que regtest et Signet.
> Ce document fait foi pour la politique monétaire : le moteur Rust (`crates/btcf-core`), le modèle de référence
> Python (`reference/`) et la banque de la chaîne (`crates/btcf-chain`) doivent s'y conformer bit à bit.
>
> Architecture : BTCf est sa propre chaîne. Solana en est la base d'exécution — comptes de 32 octets, transactions
> atomiques, verrous de comptes, créneaux — et non le réseau hôte. Aucun programme BTCf n'est déployé sur Solana.
> La finalité d'un bloc BTCf n'est pas celle d'un cluster Solana, et elle n'est pas en millisecondes.

## 1. Unités et types

| Grandeur | Unité de base | Type |
|---|---|---|
| BTC | satoshi (1e-8 BTC) | `u64` |
| BTCf | « fsat » (1e-8 BTCf), 8 décimales | `u64` |
| sBTCf | part de pool, 8 décimales | `u64` |
| Temps | secondes Unix | `i64` |

Toute l'arithmétique monétaire est entière. Les produits intermédiaires sont calculés en `u128`, toutes les opérations
sont vérifiées (`checked_*`) : un dépassement est une erreur, jamais une troncature silencieuse. Aucun flottant.

## 2. Constantes

| Nom | Valeur | Sens |
|---|---|---|
| `RATE_DEN` | `10^18` | dénominateur de point fixe |
| `EPOCH_RATE_NUM` | `107_386_225_866_594` | `floor(((1,04)^(1/365,25) − 1) · 10^18)` |
| `EPOCH_SECONDS` | `86_400` | un jour ; une année julienne (31 557 600 s) en compte 365,25 |
| `VALIDATOR_SHARE_BPS` | `2_500` | 25 % de l'émission aux validateurs |
| `BPS_DEN` | `10_000` | |
| `VIRTUAL_SHARES` = `VIRTUAL_ASSETS` | `1_000_000` | décalage virtuel du pool (anti-manipulation) |
| `UNBONDING_SECONDS` | `604_800` (7 j, paramètre) | délai de sortie du staking |
| `MAX_VALIDATORS` | `100` | une clé de caisse par validateur ; au-delà, votes post-quantiques et feuille Bitcoin trop lourds |
| `MIN_SUPPLY` | `100_000` fsat (0,001 BTCf) | plancher de supply après un rachat (§4.2) |
| `MAX_RESERVE_SATS` | `2_100_000_000_000_000` (21 M BTC) | plafond de `R_tot` : il n'existe pas davantage de bitcoins |
| `MAX_SUPPLY` | `2^62` fsat (≈ 4,6 · 10¹⁰ BTCf) | plafond de `S_eff` ; garantit que `S + émission` tient toujours dans un `u64` |
| `MAX_FEE_BPS` | `100` | plafond des frais de conversion (1 %) |
| `MAX_UNBONDING_SECONDS` | `7_776_000` (90 j) | plafond du délai de sortie |

Paramètres de configuration (bornés) : `mint_fee_bps` (max 100), `redeem_fee_bps` (max 100) ; la genèse de la chaîne
BTCf les fixe tous deux à **0** : une émission ou un rachat ne paie que le frais réseau en BTCf (et, pour un rachat, le
frais du mineur Bitcoin du paiement). Le moteur garde `redeem_fee_bps = 10` par défaut pour ses vecteurs différentiels.
Autres paramètres :
`min_redeem_sats` (défaut 10 000, ≥ 1), `min_deposit_sats` (défaut 10 000, ≥ 1), `min_stake` (défaut 1 000 fsat, ≥ 1),
`unbonding_seconds` (défaut 604 800, de 0 à `MAX_UNBONDING_SECONDS`), `btc_confirmations` (défaut 6, hors moteur).

Les époques sont de durée fixe à partir de `genesis_ts` : l'époque `k` couvre `[genesis_ts + k·L, genesis_ts + (k+1)·L)`
avec `L = EPOCH_SECONDS`. Pas de jours calendaires ni de fuseau : la règle est indépendante de tout calendrier.

## 3. État (`Ledger`)

```
reserve_total      R_tot   sats sous séquestre, attestés par le quorum
reserve_committed  R_com   sats dus aux rachats en attente de règlement Bitcoin
supply             S       BTCf émis et non détruits (tous détenteurs, coffres compris)
pool_assets        A       BTCf acquis au pool de staking (hors récompenses non acquises)
pool_shares        Sh      sBTCf en circulation
unvested_rewards   U       récompenses de staking émises, pas encore acquises
vest_last_ts, vest_end_ts
unbonding_total    B       BTCf en cours de sortie du staking (tickets)
validator_unclaimed V      BTCf émis pour les validateurs, non encore retirés
epoch, epoch_start_ts
acc_supply_seconds (u128), last_accrual_ts
```

Grandeurs dérivées :

- `R = R_tot − R_com` : réserve libre.
- `pending(t)` : émission courue de l'époque en cours (§5).
- `S_eff = S + pending(t)` : supply effective (émise + courue).
- `P = R / S_eff` : couverture en sats par fsat. **Seule `S_eff` sert aux cotations.**
- `liquid = S − A − U − B − V` : BTCf librement détenus par les utilisateurs.

Les BTCf stakés existent **une seule fois** : dans `S` (et dans le coffre du pool). Les sBTCf sont un titre sur `A`,
jamais additionnés à `S`.

### 3.1 Temps

- **Horloge monotone** : toute opération utilise `now := max(now, last_accrual_ts)`. Une horloge qui recule est sans effet.
- **Toucher l'état** (`touch(now)`) = dans cet ordre : (1) si `now ≥ fin_époque`, erreur `EpochAdvanceRequired` ;
  (2) provision de l'émission jusqu'à `now` (§5.1) ; (3) acquisition des récompenses jusqu'à `now` (§6).
- Opérations qui touchent l'état avant tout calcul : dépôt, demande de rachat, remboursement de rachat, stake, demande
  de sortie, et toute lecture de cours (`preview`).
- Opérations qui **ne** touchent **pas** l'état, et restent donc possibles même si l'époque n'a pas été avancée :
  règlement d'un rachat, retrait d'un ticket de sortie (qui compare `now` brut à `unlock`), retrait des récompenses de
  validateur, ajustements de réserve. Aucune ne dépend d'un cours.
- **Atomicité** : une opération qui échoue ne modifie aucun champ.

## 4. Conversion BTC ↔ BTCf

### 4.1 Dépôt (`mint`)
Entrée : `d` sats confirmés (≥ `min_deposit_sats`).

```
fee  = ceil(d · mint_fee_bps / 10_000)
net  = d − fee
m    = net                              si S = 0            (genèse : 1 BTCf = 1 BTC)
m    = floor(net · S_eff / R)           si S > 0 et R > 0
       erreur ReserveEmpty              si S > 0 et R = 0
R_tot += d ;  S += m                    (m > 0 exigé)
       erreur ReserveCapExceeded        si R_tot > MAX_RESERVE_SATS après l'opération
       erreur SupplyCapExceeded         si S_eff > MAX_SUPPLY après l'opération
```

Les frais restent dans la réserve (ils profitent à tous les détenteurs) : il n'existe pas de bénéficiaire de frais.

### 4.2 Rachat (`redeem`) — en deux temps
Demande (utilisateur) : brûle `b` fsat et fige la créance en sats.

```
gross  = floor(b · R / S_eff)
fee    = ceil(gross · redeem_fee_bps / 10_000)
payout = gross − fee                    (payout ≥ min_redeem_sats exigé, payout ≥ min_sats_out de l'utilisateur)
S −= b ;  R_com += payout
```

Ordre des contrôles : `b = 0` → `ZeroAmount` ; `b > liquid` → `InsufficientLiquid` ; `payout < min_redeem_sats` →
`BelowMinimum` ; `payout < min_sats_out` → `SlippageExceeded` ; `0 < S − b < MIN_SUPPLY` → `BelowSupplyFloor`. La chaîne
exige en outre un script de sortie Bitcoin standard (`P2PKH`, `P2SH`, `P2WPKH`, `P2WSH`, `P2TR`), faute de quoi la
demande est refusée.

**Plancher de supply.** Un rachat doit laisser soit `S = 0`, soit `S ≥ MIN_SUPPLY`. Sans cela, un détenteur unique
pourrait réduire la supply à quelques fsat alors que ses frais de rachat restent dans la réserve : un fsat vaudrait
alors des millions de sats et chaque dépôt ultérieur perdrait son reste d'arrondi à son profit (variante de l'attaque
d'inflation des coffres ERC-4626). Avec le plancher, un dépôt perd au plus un fsat, dont la valeur reste de l'ordre de
`1 + redeem_fee · (capital recyclé) / MIN_SUPPLY` sats. Des détenteurs de poussière peuvent toujours regrouper leurs
BTCf (transfert) pour racheter la totalité restante en une fois.

Règlement (quorum, après confirmations de la transaction Bitcoin) : `R_tot −= payout ; R_com −= payout`.
Les frais de minage Bitcoin sont prélevés sur `payout` (l'utilisateur reçoit `payout − frais_minage`,
plafonnés par `max_btc_fee_sats` fixé à la demande). La réserve diminue donc d'exactement `payout`.

Remboursement (quorum uniquement, si le règlement Bitcoin est impossible, par exemple un montant inférieur aux frais de
minage minimum majorés du seuil de poussière) : les ponts des validateurs attestent `AttestRefund { id }` chacun de
leur côté ; au quorum, la créance est reconvertie au cours du moment, comme un dépôt sans frais :
`m = floor(payout · S_eff / R)` (ou `payout` si `S = 0`), **`R` étant la réserve libre avant libération de la
créance**, puis `R_com −= payout ; S += m` (`m > 0` exigé ; `SupplyCapExceeded` si `S_eff > MAX_SUPPLY` après
l'opération). Il n'existe pas d'annulation unilatérale par l'utilisateur (risque de double paiement).

### 4.4 Ajustements de réserve (quorum uniquement)

- Dépréciation (`write_down_reserve(x)`, `x ≤ R`) : `R_tot −= x`. Constate une perte (vol, sortie irrécupérable).
  C'est la seule opération, avec l'émission, qui diminue `P` ; la perte est supportée au prorata par tous les détenteurs.
- Réévaluation (`write_up_reserve(x)`) : `R_tot += x`. Constate un excédent sous séquestre (dépôt non créditable,
  reliquat de frais de minage). N'émet rien : profite à tous les détenteurs. Refusée (`ReserveCapExceeded`) si
  `R_tot` dépasserait `MAX_RESERVE_SATS`.

### 4.3 Propriété d'arrondi
Tous les arrondis sont en faveur du protocole (des détenteurs restants). Conséquence démontrable et testée :
**aucune opération utilisateur (dépôt, rachat, staking, sortie) ne diminue `P`** ; seule l'émission le fait.

## 5. Émission

Taux journalier `r = EPOCH_RATE_NUM / RATE_DEN ≈ 0,010739 %` ; `(1 + r)^365,25 = 1,04` (exactement, à l'arrondi
près : `(1 + r)^1461`, soit quatre ans, vaut `1,04^4` à moins de `10^-14` près en relatif ; testé).

### 5.1 Provision continue, émission journalière
À chaque opération modifiant `S` (et à chaque lecture de cours), avec `t' = min(now, fin_époque)` :

```
acc_supply_seconds += S · (t' − last_accrual_ts) ;  last_accrual_ts = t'
pending = floor( floor(acc_supply_seconds / L) · EPOCH_RATE_NUM / RATE_DEN )
```

`pending` est l'émission **courue** : `r ×` (supply moyenne pondérée par le temps depuis le début de l'époque, rapportée
à `L`). À supply constante, elle croît linéairement de 0 à `floor(S · r)`.

Justification : si l'émission n'était reconnue qu'à l'instant du changement d'époque, `P` chuterait de 0,011 % d'un bloc
à l'autre ; il suffirait de racheter juste avant et de redéposer juste après pour échapper à la dilution (arbitrage de
« date de détachement »). En cotant sur `S_eff`, `P` est continu dans le temps et cet arbitrage disparaît. L'émission
reste journalière, déterministe et recalculable par quiconque à partir de l'historique de `S`.

### 5.2 Changement d'époque (`advance_epoch`)
Moteur : exigé dès que `now ≥ fin_époque` ; **toute autre opération est refusée tant que l'époque n'est pas avancée**
(`EpochAdvanceRequired`). Une époque par appel (rattrapage séquentiel si plusieurs époques de retard).

Chaîne : chaque bloc commence par clore, dans l'ordre, toutes les époques dont la fin est `≤` son horodatage
(`Runtime::begin_block`, exécuté par tous les nœuds avant la première transaction ; un bloc vide le fait aussi), puis
admet les candidats prêts. `EpochAdvanceRequired` n'est donc jamais vu par une transaction. L'instruction
`AdvanceEpoch` reste acceptée pour compatibilité ; elle échoue (`EpochNotOver`) puisque l'époque est toujours à jour.

```
E   = min(pending à fin_époque, MAX_SUPPLY − S)      (tronquée au plafond : ne peut jamais échouer)
E_v = floor(E · 2500 / 10000) ;  E_s = E − E_v

Validateurs (n actifs, points p_i gagnés dans l'époque, T = Σ p_i) :
  si n = 0           : rien n'est émis
  si T = 0           : p_i := 1 pour tous (partage égal)
  pay_i = floor(E_v · p_i / T) ;  V += Σ pay_i ;  S += Σ pay_i     (la poussière d'arrondi n'est pas émise)

Stakers :
  (les récompenses précédentes sont d'abord intégralement acquises : A += U ; U = 0)
  si Sh = 0          : E_s n'est PAS émis
  sinon              : U = E_s ; S += E_s ; acquisition linéaire sur toute la nouvelle époque

epoch += 1 ; acc_supply_seconds = 0 ; last_accrual_ts = début de la nouvelle époque ; points remis à 0
vest_last_ts = début de la nouvelle époque ; vest_end_ts = fin de la nouvelle époque   (dans tous les cas)
```

`T` et les produits `E_v · p_i` sont calculés en 128 bits : aucune valeur des points ne peut faire échouer le
changement d'époque (qui bloquerait tout le protocole).

Conséquences assumées :
- L'émission effective par époque est `≤ floor(S̄ · r)`. Elle est égale à cette borne (à moins de `n` fsat près) dès
  qu'il existe au moins un validateur actif et un staker. « 4 % par an » est donc un **plafond** atteint en régime normal.
- Les émissions non distribuables (pas de staker) ne sont jamais mises en réserve pour un futur bénéficiaire :
  cela créerait une cagnotte capturable par le premier arrivant.

## 6. Staking et sBTCf

Pool de parts à comptabilité **interne** (`A`, `Sh` sont des champs d'état ; le solde du compte de jetons du coffre
n'entre dans aucun calcul : un don direct au coffre ne modifie pas le prix de la part).

Acquisition (`sync_vesting`, avant toute opération de pool), `t' = min(now, vest_end_ts)` :
`rel = U` si `t' = vest_end_ts`, sinon `floor(U · (t' − vest_last_ts) / (vest_end_ts − vest_last_ts))` ;
`A += rel ; U −= rel ; vest_last_ts = t'`.

Dépôt de `a` fsat (≥ `min_stake`, `a ≤ liquid`) : `sh = floor(a · (Sh + VS) / (A + VA))` (`sh > 0` exigé) ;
`A += a ; Sh += sh`.

Demande de sortie de `sh` parts : `a = floor(sh · (A + VA) / (Sh + VS))` ; `A −= a ; Sh −= sh ; B += a` ;
ticket `(a, unlock = now + UNBONDING_SECONDS)`. Le montant est figé : **aucune récompense pendant le délai**.
Si `Sh = 0` après l'opération : le reliquat `A + U` (part des parts virtuelles, récompenses non acquises) est
**brûlé** (`S −= A + U ; A = U = 0`).

Retrait du ticket après `unlock` : `B −= a`, transfert des BTCf à l'utilisateur.

Prix de la part : `(A + VA) / (Sh + VS)`, initialement 1, **jamais décroissant** tant que `Sh > 0`.

Défenses : acquisition linéaire (pas de capture d'une émission par un dépôt de dernière minute), délai de sortie,
parts virtuelles (pas d'attaque du premier déposant, pas de cagnotte pour un staker poussière), comptabilité interne
(pas d'attaque par donation), `min_shares_out` / `min_assets_out` côté chaîne.

## 7. Validateurs

Un validateur signe les blocs et, avec la majorité, les paiements Bitcoin de la caisse. Il n'est pas nommé par
une personne. Pour entrer, un compte verrouille l'équivalent d'un BTC en BTCf, au taux du moment. Cette somme lui est rendue
s'il s'arrête. Pendant six mois il ne fait rien. Les six mois suivants il vérifie les blocs. Au bout d'un an,
et seulement s'il a au moins 95 % de vérifications justes sur au moins 20 blocs, il peut donner sa clé Bitcoin
pour le multisig de la caisse. Avant ce droit de vote, cette clé n'est pas demandée, et il ne signe aucun envoi.

Seuil : `q = floor(2n/3) + 1` attestations distinctes pour toute action.

Multisig de la caisse : la chaîne enregistre la clé Bitcoin de chaque validateur (dans la genèse, ou par
`DeclareSigner` puis admission au changement d'époque) et le multisig qui détient la réserve (`custody`). Le multisig
cible est celui des clés des validateurs actifs, seuil `floor(2k/3) + 1` sur `k` clés. Quand il diffère de `custody`
(admission, départ, `SetValidators`), le coordinateur (premier validateur actif, par compte, qui détient une clé de
`custody`) construit une transaction Bitcoin qui dépense toutes les UTXO de `custody` vers l'adresse de réserve cible,
moins les frais de minage (§8) ; chaque pont la reconstruit et ne cosigne qu'une transaction identique. Une fois
confirmée, et seulement si elle emporte toute la réserve (hors poussière, §8), chaque validateur actif l'atteste (`AttestRotation { btc_txid, fee_sats, target }`, `target` = hash du
multisig cible) ; au quorum, `custody` devient la cible, l'ancien multisig est gardé (`retired`) pour vérifier les
paiements faits juste avant, et les frais sont constatés en dépréciation de réserve. Une réserve vide change de mains
sans transaction (`btc_txid` nul). Pendant le déplacement, les émissions vont à la nouvelle adresse et les retraits
attendent.

Signatures post-quantiques : chaque validateur a une clé ML-DSA-65 (FIPS 204) enregistrée (dans la genèse, ou par
`RegisterPqKey` avant `Join`, qui est refusé sans). Ses propositions, votes et précommits portent une signature
ed25519 **et** une signature ML-DSA ; un certificat de bloc n'est valide que si chacun de ses `q` précommits porte les
deux. Toute transaction d'un compte qui a enregistré une clé ML-DSA (validateur ou non) doit porter les deux
signatures. Détails et limites : `docs/THREAT_MODEL.md`, section « Ordinateur quantique ».

Points : un validateur gagne 1 point par opération (dépôt exécuté, rachat réglé, action de gouvernance exécutée) qu'il a
attestée dans l'époque où elle s'exécute. Les 25 % de l'émission sont répartis au prorata des points (§5.2).

Il n'y a **pas de slashing** en v0 : aucune garantie économique n'est annoncée. La sécurité repose sur l'hypothèse
« moins de `n − q + 1` validateurs défaillants pour la vivacité, moins de `q` malveillants pour la sûreté »
(voir `docs/THREAT_MODEL.md`).

## 8. Dépôts Bitcoin

La caisse est une sortie Taproot (P2TR, BIP 341) à une seule feuille tapscript (BIP 342). La clé interne est le point
« rien dans la manche » `H` de BIP 341 (`50929b74…803ac0`), dont personne ne connaît le logarithme discret : le
chemin par clé est inutilisable, seule la feuille dépense. Adresse dérivable et vérifiable par tous :

```
<recipient: 32 octets> OP_DROP
<x_1> OP_CHECKSIG <x_2> OP_CHECKSIGADD … <x_n> OP_CHECKSIGADD <m> OP_NUMEQUAL
```

`x_i` : coordonnée x de la clé compressée du validateur `i`, clés triées par leur encodage compressé ; `m` = quorum
`floor(2n/3)+1` ; `n ≤ MAX_VALIDATORS` (100). `recipient` vaut 32 zéros pour la caisse (l'adresse de réserve). Une
adresse par bénéficiaire serait dérivable de la même façon, mais elle n'est ni annoncée ni surveillée : un envoi vers
elle ne serait pas crédité. Une dépense porte exactement `m` signatures Schnorr
`SIGHASH_DEFAULT` (BIP 340) et une pile vide pour chaque autre clé. `OP_CHECKMULTISIG` (P2WSH, au plus 20 clés)
ne suffisait pas au-delà de 20 validateurs.

Limites Bitcoin : une transaction standard pèse au plus 400 000 unités ; avec 100 validateurs (67 signatures), une
entrée pèse environ 7 900 unités, soit une cinquantaine d'entrées par transaction. Le frais de minage d'une
transaction de la caisse est `max(withdrawal_fee_sats, fee_rate_sat_vb × vsize)`, calculé sur son poids exact ; il
est prélevé sur le montant d'un rachat, et passé en perte de réserve pour un déplacement ou une fusion. Les ponts
refusent de construire une transaction sous 1 sat par vbyte ou au-dessus du poids standard.

Pour que tout paiement et le déplacement tiennent en une transaction, la caisse garde au plus `k` sorties, `k` étant
le nombre d'entrées d'une transaction standard à deux sorties (ou `max_reserve_utxos` s'il est plus petit). Au-delà,
le coordinateur fusionne ses `k` plus petites sorties en une sortie de la même adresse ; un cosignataire ne signe que
si sa propre vue dépasse `k` et que la fusion dépense exactement `k` de ses sorties. Une fois la fusion confirmée,
chaque validateur actif l'atteste (`AttestConsolidation { btc_txid, fee_sats }`) ; au quorum, le frais est passé en
perte de réserve. Une sortie qui vaut moins que le frais de sa propre entrée (de la poussière envoyée par n'importe
qui) n'est jamais dépensée.

Une transaction Bitcoin ne justifie qu'une opération : la chaîne enregistre le txid de chaque règlement, déplacement
ou fusion (`btc_spends`) et refuse toute attestation qui le réutilise. Un paiement de rachat verse le montant dans sa
première sortie ; chaque entrée dépense la sortie Taproot d'un multisig de la caisse, par sa feuille et son bloc de
contrôle.

L'adresse du compte BTCf existe avant le dépôt. Une transaction Bitcoin d'émission contient, dans le même message :

- un UTXO qui paie l'adresse de réserve de la fédération : son montant en sats est le collatéral ;
- un UTXO `OP_RETURN` de 32 octets : l'adresse déjà existante à laquelle les BTCf sont émis.

Identité d'un dépôt : `(txid, vout)` de l'UTXO de collatéral. Il n'est attestable que si les deux sorties sont
présentes, pour un montant ≥ `min_deposit_sats`, avec ≥ `btc_confirmations` confirmations sur la meilleure chaîne
vue par le validateur. La chaîne enregistre un reçu indexé par `(txid, vout)` : une seconde exécution du même
dépôt échoue structurellement.

## 9. Invariants (vérifiés par tests de propriétés, séquences aléatoires comparées au modèle Python de `reference/` et assertions en ligne ; pas encore de fuzzing guidé par la couverture)

- **I1** `R_com ≤ R_tot`.
- **I2** `S = liquid + A + U + B + V`, et `liquid = Σ soldes utilisateurs`.
- **I3** `P` ne décroît sous aucune opération autre que l'écoulement du temps (émission courue) et une dépréciation
  explicite de réserve votée par le quorum.
- **I4** Le prix de la part sBTCf ne décroît jamais tant que `Sh > 0`.
- **I5** Émission d'une époque `≤ floor(S̄ · r)` ; égalité à `n` fsat près si validateurs et stakers présents.
- **I6** Un `(txid, vout)` donne lieu à au plus une émission.
- **I7** `Σ rachats en attente = R_com` ; `Σ tickets de sortie = B`.
- **I8** Aucun aller-retour ne crée de valeur : dépôt→rachat rend `≤` sats déposés ; stake→sortie rend `≤` fsat stakés
  (hors récompenses acquises).
- **I9** Le rachat de toute la supply, dans n'importe quel ordre, ne demande jamais plus que `R` (solvabilité à 100 %
  par construction : il n'y a pas de course au guichet rentable).
- **I10** Aucune émission ni mouvement de réserve sans `q` attestations de validateurs distincts et actifs.
- **I11** `R_tot ≤ MAX_RESERVE_SATS` et `S ≤ MAX_SUPPLY` ; le changement d'époque n'échoue jamais une fois l'époque
  écoulée (vivacité), quels que soient l'état et les points.

## 10. Cas limites assumés

- **Parts virtuelles.** Une fraction `VS / (Sh + VS)` des récompenses de staking revient aux parts virtuelles : elle
  n'appartient à personne et est brûlée quand le pool se vide. Négligeable dès que quelques BTCf sont stakés
  (10⁻⁴ pour 100 BTCf), dominante si le pool ne contient que de la poussière.
- **Pool vide à la frontière d'époque.** Les 75 % des stakers ne sont pas émis ; `P` remonte alors de la part courue
  correspondante au changement d'époque, au profit de tous les détenteurs au prorata.
- **Supply nulle.** Si toute la supply est rachetée, les frais de rachat accumulés restent dans la réserve ; le dépôt
  suivant est émis à 1:1 (règle de genèse) et ce reliquat le couvre en plus.
- **Réserve libre nulle avec supply non nulle** (dépréciation totale) : plus aucun cours ne peut être établi, dépôts et
  remboursements échouent (`ReserveEmpty`) jusqu'à une réévaluation votée.
- **Dépôt Bitcoin inférieur à `min_deposit_sats`** ou n'émettant aucun fsat : non créditable par le moteur ; il reste
  sous séquestre et relève d'une décision du quorum (restitution hors protocole ou réévaluation de réserve).
- **Horizon du plafond de supply.** À 4 %/an à partir de 21 millions de BTCf, `S` atteint `MAX_SUPPLY` après environ
  196 ans. L'émission est alors tronquée (puis nulle) et les dépôts refusés (`SupplyCapExceeded`) ; rachats, staking et
  changements d'époque continuent de fonctionner. Une redénomination relèverait d'une nouvelle version du protocole.
