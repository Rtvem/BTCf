"""Génère les vecteurs de test différentiels BTCf dans `vectors/` (déterministe, graine fixe, SPEC v0.4).

Usage :
    python gen_vectors.py                 # (ré)écrit vectors/*.json, vectors/MANIFEST.json, vectors/FORMAT.md
    python gen_vectors.py --check         # régénère en mémoire et compare aux fichiers présents (déterminisme)
    python gen_vectors.py --sequences 26 --out D:\\ailleurs   # jeu complet (≈ 40 Mo), à garder hors du dépôt

Le jeu versionné est volontairement petit (≤ 900 Ko par profil). Les séquences d'indice supérieur sont les mêmes
générateurs avec d'autres graines : `test_ref.py` en rejoue 26 par profil en mémoire.

Le format est décrit dans FORMAT_MD ci-dessous (écrit tel quel dans vectors/FORMAT.md).
Le générateur pseudo-aléatoire est un SplitMix64 local : la sortie ne dépend pas de la version de Python.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

import btcf_ref as ref
from btcf_ref import MAX_RESERVE_SATS, MAX_SUPPLY, Config, Ledger, LedgerError, quorum

FORMAT = "btcf-vectors/2"
SPEC_VERSION = "0.4"
BASE_SEED = 0xB7CF_2026
SEQUENCES_ON_DISK = 4
OPS_PER_SEQUENCE = 170
MAX_FILE_BYTES = 900_000  # u64_edges carries a 100-validator federation in every state dump

L = ref.EPOCH_SECONDS
M64 = 2**64 - 1

FORMAT_MD = """# Vecteurs de test BTCf — format `btcf-vectors/2` (SPEC v0.4)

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
"""


# --- Générateur pseudo-aléatoire -------------------------------------------------------------------------------------


class Rng:
    """SplitMix64."""

    def __init__(self, seed: int):
        self.s = seed & M64

    def u64(self) -> int:
        self.s = (self.s + 0x9E3779B97F4A7C15) & M64
        z = self.s
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
        return z ^ (z >> 31)

    def below(self, n: int) -> int:
        """Entier dans [0, n). n peut dépasser 2^64."""
        assert n > 0
        x = self.u64()
        if n > M64:
            x = (x << 64) | self.u64()
        return x % n

    def range(self, lo: int, hi: int) -> int:
        """Entier dans [lo, hi] (bornes incluses)."""
        assert lo <= hi, (lo, hi)
        return lo + self.below(hi - lo + 1)

    def pct(self, p: int) -> bool:
        return self.below(100) < p

    def choice(self, seq):
        return seq[self.below(len(seq))]

    def weighted(self, pairs):
        total = sum(w for _, w in pairs)
        x = self.below(total)
        for item, w in pairs:
            if x < w:
                return item
            x -= w
        raise AssertionError

    def log_range(self, lo: int, hi: int) -> int:
        """Entier dans [lo, hi], longueur binaire tirée uniformément (couvre tous les ordres de grandeur)."""
        assert 1 <= lo <= hi
        bits = self.range(lo.bit_length(), hi.bit_length())
        a = max(lo, 1 << (bits - 1))
        b = min(hi, (1 << bits) - 1)
        return self.range(a, b)

    def sample(self, seq, k: int):
        pool = list(seq)
        out = []
        for _ in range(k):
            out.append(pool.pop(self.below(len(pool))))
        return out


# --- Profils ---------------------------------------------------------------------------------------------------------

BASE_WEIGHTS = {
    "deposit": 18,
    "request_redeem": 14,
    "settle_redeem": 10,
    "refund_redeem": 3,
    "stake": 14,
    "request_unstake": 10,
    "claim_unstake": 9,
    "claim_validator": 4,
    "set_validators": 1,
    "write_down_reserve": 0,
    "write_up_reserve": 0,
    "accrue": 5,
    "advance_epoch": 2,  # hors échéance : EpochNotEnded attendu
}


def _w(**over):
    w = dict(BASE_WEIGHTS)
    w.update(over)
    return w


MIN1 = dict(min_deposit_sats=1, min_redeem_sats=1, min_stake=1)

# Chaque profil : configs possibles, tailles initiales de la fédération, mode de montants, pas de temps (secondes),
# probabilité (%) d'un saut de plusieurs époques, d'opérations tentées alors que l'époque est échue, d'attestations
# invalides, d'identifiants invalides, d'horloge qui recule, de sortie totale du pool.
PROFILES = [
    dict(
        name="normal",
        configs=[{}],
        validators=[4],
        amounts="normal",
        weights=_w(),
        dt=L // 10, jump=0, late=5, bad_attest=2, bad_id=3, regress=1, full_exit=10,
    ),
    dict(
        name="tiny",
        configs=[
            dict(MIN1),
            dict(MIN1, mint_fee_bps=1, redeem_fee_bps=1),
            dict(MIN1, mint_fee_bps=100, redeem_fee_bps=0),
        ],
        validators=[1, 3, 4],
        amounts="tiny",
        weights=_w(),
        dt=L // 10, jump=0, late=5, bad_attest=2, bad_id=3, regress=1, full_exit=15,
    ),
    dict(
        name="u64_edges",
        configs=[{}, dict(mint_fee_bps=100, redeem_fee_bps=100), dict(MIN1, redeem_fee_bps=0)],
        validators=[1, 4, 16, 100],
        amounts="huge",
        weights=_w(deposit=22, write_up_reserve=3, write_down_reserve=2),
        dt=L // 10, jump=1, late=5, bad_attest=2, bad_id=3, regress=1, full_exit=10,
    ),
    dict(
        name="caps",
        configs=[dict(MIN1), dict(MIN1, redeem_fee_bps=0)],
        validators=[3, 4],
        amounts="caps",
        weights=_w(deposit=24, write_down_reserve=3, write_up_reserve=4, refund_redeem=6),
        dt=2 * L // 15, jump=1, late=5, bad_attest=1, bad_id=2, regress=1, full_exit=10,
        prelude="caps",
    ),
    dict(
        name="reserve_adjust",
        configs=[{}, dict(MIN1)],
        validators=[3, 4, 7],
        amounts="normal",
        weights=_w(write_down_reserve=8, write_up_reserve=8, refund_redeem=6),
        dt=L // 10, jump=1, late=10, bad_attest=2, bad_id=3, regress=1, full_exit=10,
    ),
    dict(
        name="empty_pool",
        configs=[{}, dict(MIN1)],
        validators=[3, 4, 7],
        amounts="normal",
        weights=_w(stake=10, request_unstake=16, claim_unstake=10),
        dt=2 * L // 15, jump=1, late=5, bad_attest=1, bad_id=2, regress=1, full_exit=60,
    ),
    dict(
        name="no_validators",
        configs=[{}, dict(redeem_fee_bps=0)],
        validators=[0, 3, 4],
        amounts="normal",
        weights=_w(set_validators=2),
        dt=L // 10, jump=1, late=5, bad_attest=2, bad_id=3, regress=1, full_exit=15,
        dissolve=True,  # la fédération se dissout (set_validators([])) en cours de séquence
    ),
    dict(
        name="late_epochs",
        configs=[{}, dict(unbonding_seconds=0), dict(unbonding_seconds=ref.MAX_UNBONDING_SECONDS)],
        validators=[2, 4, 5],
        amounts="normal",
        weights=_w(),
        dt=L // 5, jump=12, late=45, bad_attest=1, bad_id=2, regress=2, full_exit=15,
    ),
    dict(
        name="fees_max",
        configs=[dict(mint_fee_bps=100, redeem_fee_bps=100), dict(mint_fee_bps=37, redeem_fee_bps=99)],
        validators=[1, 2, 3, 7, 16],
        amounts="normal",
        weights=_w(set_validators=4, claim_validator=7),
        dt=L // 10, jump=1, late=5, bad_attest=3, bad_id=3, regress=1, full_exit=15,
    ),
    dict(
        name="chaos",
        configs=[{}, dict(MIN1, mint_fee_bps=5)],
        validators=[1, 4, 6, 16],
        amounts="mixed",
        weights=_w(set_validators=3, advance_epoch=5, accrue=6, write_down_reserve=2, write_up_reserve=2),
        dt=L // 6, jump=5, late=25, bad_attest=15, bad_id=15, regress=8, full_exit=25,
    ),
]

GENESIS_CHOICES = [0, 1_700_000_000, 1_788_000_000, -1_000_000_000, 2**40]
VALIDATOR_UNIVERSE = list(range(128))


# --- Construction des opérations -------------------------------------------------------------------------------------


def pick_deposit(rng: Rng, led: Ledger, now: int, mode: str) -> int:
    c = led.config
    if mode == "mixed":
        mode = rng.weighted([("normal", 70), ("tiny", 15), ("huge", 10), ("caps", 5)])
    if mode == "tiny":
        return rng.choice([0, 1, 1, 2, 3, 5, rng.range(1, 1000), rng.range(1, 10**6)])
    if mode == "huge":
        return rng.choice(
            [
                2**61,
                2**63 - 1,
                2**63,
                2**64 - 1,
                MAX_RESERVE_SATS,
                rng.log_range(2**45, 2**51),
                rng.log_range(2**45, 2**63),
                rng.log_range(10_000, 2**40),
                rng.log_range(10_000, 2**40),
            ]
        )
    if mode == "caps":
        room = MAX_RESERVE_SATS - led.reserve_total
        opts = [rng.log_range(1, 10**15), rng.log_range(1, 10**6)]
        if room > 0:
            opts += [room, room + 1, rng.range(1, room)]
        v = led.view_at(now)
        if v.supply > 0 and v.reserve_free > 0 and v.supply_eff < MAX_SUPPLY:
            # dépôt qui amène S_eff juste sous (ou juste au-dessus de) MAX_SUPPLY
            d = (MAX_SUPPLY - v.supply_eff) * v.reserve_free // v.supply_eff
            if 0 < d <= U64:
                opts += [d, d, d + 1, d + 2, max(1, d - rng.range(0, 3)), max(1, d // rng.range(2, 50))]
        return min(rng.choice(opts), U64)
    if rng.pct(4):
        return rng.choice([0, 1, c.min_deposit_sats - 1, c.min_deposit_sats])
    return rng.log_range(c.min_deposit_sats, 10**10)


U64 = 2**64 - 1


def pick_part(rng: Rng, total: int, full_exit: int = 12) -> int:
    """Une part de `total` : surtout valide, avec les bornes 0, 1, total − 1, total, total + 1."""
    if total == 0:
        return rng.choice([0, 1])
    if rng.below(100) < full_exit:
        return total
    r = rng.below(100)
    if r < 3:
        return 0
    if r < 9:
        return 1
    if r < 14:
        return total + 1
    if r < 19 and total > 1:
        return total - 1
    return rng.range(1, max(1, total // rng.choice([1, 1, 2, 3, 10, 100, 10_000])))


def pick_attesters(rng: Rng, led: Ledger, bad: int) -> list[int]:
    active = sorted(led.validator_points)
    n = len(active)
    q = quorum(n)
    if n < q:  # n = 0
        return [999] if rng.pct(bad) else []
    att = rng.sample(active, rng.range(q, n))
    if rng.pct(bad):
        kind = rng.below(3)
        if kind == 0:
            att = att[: q - 1]  # quorum manquant
        elif kind == 1:
            att = att + [att[0]]  # doublon
        else:
            att = att + [999]  # inconnu
    return att


def pick_id(rng: Rng, existing: list[int], next_id: int, bad: int):
    if not existing or rng.pct(bad):
        return rng.choice([next_id, next_id + 7, 0, 2**64 - 1])
    return rng.choice(existing)


def build_op(rng: Rng, led: Ledger, now: int, p: dict, forced: str | None = None) -> dict:
    weights = dict(p["weights"])
    if len(led.redeems) > 4:
        weights["settle_redeem"] *= 6
    if len(led.tickets) > 4:
        weights["claim_unstake"] *= 6
    kind = forced or rng.weighted(sorted(weights.items()))
    op: dict = {"op": kind, "now": now}

    if kind == "deposit":
        op["sats"] = pick_deposit(rng, led, now, p["amounts"])
        op["attesters"] = pick_attesters(rng, led, p["bad_attest"])
    elif kind == "request_redeem":
        op["amount"] = pick_part(rng, led.liquid)
        op["min_sats_out"] = 0
        if rng.pct(20):  # glissement : exactement le paiement attendu, ou un sat de plus
            try:
                exact = led.clone().request_redeem(now, op["amount"], 0)["payout"]
            except LedgerError:
                exact = 0
            op["min_sats_out"] = exact + rng.below(2)
    elif kind in ("settle_redeem", "refund_redeem"):
        op["id"] = pick_id(rng, sorted(led.redeems), led.next_redeem_id, p["bad_id"])
        op["attesters"] = pick_attesters(rng, led, p["bad_attest"])
    elif kind == "stake":
        op["amount"] = pick_part(rng, led.liquid, 5)
    elif kind == "request_unstake":
        op["shares"] = pick_part(rng, led.pool_shares, p["full_exit"])
    elif kind == "claim_unstake":
        ready = sorted(t for t, (_, unlock) in led.tickets.items() if unlock <= now)
        pool = ready if ready and not rng.pct(15) else sorted(led.tickets)
        op["id"] = pick_id(rng, pool, led.next_ticket_id, p["bad_id"])
    elif kind == "claim_validator":
        known = sorted(led.validator_balances)
        owed = [v for v in known if led.validator_balances[v] > 0]
        if rng.pct(p["bad_id"]) or not known:
            op["validator"] = 999
        else:
            op["validator"] = rng.choice(owed if owed and not rng.pct(20) else known)
    elif kind == "write_down_reserve":
        r = led.reserve_free
        k = rng.below(100)
        if r == 0:
            x = 1
        elif k < 8:
            x = r  # dépréciation totale
        elif k < 16:
            x = r + 1  # trop
        elif k < 30:
            x = max(1, r - rng.range(1, 5000))  # presque tout
        else:
            x = rng.range(1, max(1, r // rng.choice([2, 10, 100, 1000])))
        op["sats"] = x
        op["attesters"] = pick_attesters(rng, led, p["bad_attest"])
    elif kind == "write_up_reserve":
        room = MAX_RESERVE_SATS - led.reserve_total
        k = rng.below(100)
        if p["amounts"] == "huge" and k < 30:
            x = rng.choice([2**63, 2**64 - 1, room + 1])
        elif room <= 0 or k < 8:
            x = max(room, 0) + 1  # dépasse le plafond
        elif k < 14:
            x = room  # atteint exactement le plafond
        else:
            x = rng.log_range(1, room)
        op["sats"] = x
        op["attesters"] = pick_attesters(rng, led, p["bad_attest"])
    elif kind == "set_validators":
        r = rng.below(100)
        if forced:
            vals = []
        elif r < 5:
            vals = rng.sample(VALIDATOR_UNIVERSE, ref.MAX_VALIDATORS + 1)  # TooManyValidators
        elif r < 10:
            vals = [3, 5, 3]  # DuplicateValidator
        else:
            vals = rng.sample(VALIDATOR_UNIVERSE, rng.choice([1, 1, 2, 3, 4, 4, 5, 7, 10, 16]))
        op["validators"] = vals
        op["attesters"] = pick_attesters(rng, led, 0 if forced else p["bad_attest"])
    elif kind in ("accrue", "advance_epoch"):
        pass
    else:
        raise AssertionError(kind)
    return op


def caps_prelude(rng: Rng, led: Ledger, now: int, i: int) -> dict | None:
    """Amène la couverture P à ≈ 10⁻¹² sat/fsat : dépôt de 20 M BTC, stake, dépréciation de presque tout.
    Les dépôts ciblés du mode `caps` atteignent ensuite MAX_SUPPLY avec quelques millions de sats."""
    att = sorted(led.validator_points)
    if i == 0:
        return {"op": "deposit", "now": now, "sats": 2 * 10**15, "attesters": att}
    if i == 1:
        return {"op": "stake", "now": now, "amount": rng.range(10**13, 10**15)}
    if i == 2:
        return {"op": "write_down_reserve", "now": now, "sats": max(0, led.reserve_free - rng.range(500, 5000)),
                "attesters": att}
    return None


# --- Encodage --------------------------------------------------------------------------------------------------------


def enc(x):
    """Encode récursivement : tout entier devient une chaîne décimale."""
    if isinstance(x, bool):
        raise TypeError("booléen inattendu")
    if isinstance(x, int):
        return str(x)
    if isinstance(x, str):
        return x
    if isinstance(x, dict):
        return {str(k): enc(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [enc(v) for v in x]
    raise TypeError(type(x))


def dec_op(op: dict) -> dict:
    """Décode une opération de vecteur vers des entiers Python."""
    out = {}
    for k, v in op.items():
        if k == "op":
            out[k] = v
        elif isinstance(v, list):
            out[k] = [int(x) for x in v]
        else:
            out[k] = int(v)
    return out


# --- Génération ------------------------------------------------------------------------------------------------------


def generate_sequence(profile_index: int, seq_index: int, n_ops: int = OPS_PER_SEQUENCE, on_step=None) -> dict:
    """Génère une séquence. `on_step(led, op, result_or_None, error_or_None)` est appelé après chaque étape."""
    p = PROFILES[profile_index]
    seed = (BASE_SEED + 1_000_003 * profile_index + 7_919 * seq_index) & M64
    rng = Rng(seed)

    genesis = rng.choice(GENESIS_CHOICES)
    config = Config(**rng.choice(p["configs"]))
    validators = sorted(rng.sample(VALIDATOR_UNIVERSE, rng.choice(p["validators"])))
    led = Ledger(genesis, validators, config)
    dissolve_at = rng.range(30, 110) if p.get("dissolve") and validators else None
    prelude = p.get("prelude") if seq_index % 2 == 0 else None

    seq = {
        "name": f"{p['name']}-{seq_index:02d}",
        "seed": seed,
        "genesis_ts": genesis,
        "config": config.to_dict(),
        "validators": validators,
        "initial_state": led.state(),
        "steps": [],
    }

    now = genesis
    for i in range(n_ops):
        # Écoulement du temps
        r = rng.below(100)
        if r < p["jump"]:
            now += rng.range(L, 4 * L)
        elif r < p["jump"] + 25:
            pass  # même seconde
        elif r < p["jump"] + 35:
            now = max(now, led.epoch_end_ts - rng.choice([1, 1, 2, 60]))  # juste avant la fin d'époque
        elif r < p["jump"] + 40:
            now = max(now, led.epoch_end_ts)  # exactement à la fin d'époque
        else:
            now += rng.range(1, p["dt"])
        op_now = now - rng.range(1, 10**7) if rng.pct(p["regress"]) else now

        op = caps_prelude(rng, led, op_now, i) if prelude == "caps" else None
        if op is None:
            forced = None
            if max(op_now, led.last_accrual_ts) >= led.epoch_end_ts and not rng.pct(p["late"]):
                forced = "advance_epoch"
            elif dissolve_at is not None and i >= dissolve_at and led.validator_points:
                forced = "set_validators"
            op = build_op(rng, led, op_now, p, forced)

        step = {"op": op}
        try:
            step["ok"] = led.apply(op)
            step["state"] = led.state()
            if on_step:
                on_step(led, op, step["ok"], None)
        except LedgerError as e:
            step["error"] = e.name
            if on_step:
                on_step(led, op, None, e.name)
        seq["steps"].append(step)
    return seq


def stats_of(sequences: list[dict]) -> dict:
    ok: dict[str, int] = {}
    err: dict[str, int] = {}
    truncated = 0
    for s in sequences:
        for st in s["steps"]:
            if "error" in st:
                err[st["error"]] = err.get(st["error"], 0) + 1
            else:
                ok[st["op"]["op"]] = ok.get(st["op"]["op"], 0) + 1
                if st["op"]["op"] == "advance_epoch" and st["ok"]["emission"] < st["ok"]["pending"]:
                    truncated += 1
    return {
        "sequences": len(sequences),
        "steps": sum(len(s["steps"]) for s in sequences),
        "ok": dict(sorted(ok.items())),
        "errors": dict(sorted(err.items())),
        "truncated_emissions": truncated,
    }


CONSTANT_NAMES = (
    "RATE_DEN",
    "EPOCH_RATE_NUM",
    "EPOCH_SECONDS",
    "VALIDATOR_SHARE_BPS",
    "BPS_DEN",
    "VIRTUAL_SHARES",
    "VIRTUAL_ASSETS",
    "MAX_VALIDATORS",
    "MIN_SUPPLY",
    "MAX_RESERVE_SATS",
    "MAX_SUPPLY",
)


def build_all(n_sequences: int = SEQUENCES_ON_DISK) -> tuple[dict[str, bytes], dict]:
    """Retourne ({nom de fichier: contenu}, manifeste)."""
    constants = {k: getattr(ref, k) for k in CONSTANT_NAMES}
    files: dict[str, bytes] = {}
    manifest = {"format": FORMAT, "spec": SPEC_VERSION, "base_seed": BASE_SEED, "files": {}}
    for pi, p in enumerate(PROFILES):
        sequences = [generate_sequence(pi, si) for si in range(n_sequences)]
        doc = {"format": FORMAT, "spec": SPEC_VERSION, "profile": p["name"], "constants": constants,
               "sequences": sequences}
        data = (json.dumps(enc(doc), separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
        fname = f"{p['name']}.json"
        files[fname] = data
        entry = stats_of(sequences)
        entry["sha256"] = hashlib.sha256(data).hexdigest()
        entry["bytes"] = len(data)
        manifest["files"][fname] = entry
    files["FORMAT.md"] = FORMAT_MD.encode("utf-8")
    files["MANIFEST.json"] = (json.dumps(manifest, indent=1) + "\n").encode("ascii")
    return files, manifest


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="compare aux fichiers existants sans écrire")
    ap.add_argument("--sequences", type=int, default=SEQUENCES_ON_DISK, help="séquences par profil")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors"))
    args = ap.parse_args(argv)

    files, manifest = build_all(args.sequences)
    if args.check:
        bad = []
        for name, data in files.items():
            path = os.path.join(args.out, name)
            if not os.path.exists(path) or open(path, "rb").read() != data:
                bad.append(name)
        if bad:
            print("DIFFERENT :", ", ".join(bad))
            return 1
        print(f"OK : {len(files)} fichiers identiques")
        return 0

    os.makedirs(args.out, exist_ok=True)
    for name, data in files.items():
        with open(os.path.join(args.out, name), "wb") as f:
            f.write(data)
    tot_seq = tot_steps = tot_ok = 0
    too_big = []
    for name, e in manifest["files"].items():
        n_ok = sum(e["ok"].values())
        tot_seq += e["sequences"]
        tot_steps += e["steps"]
        tot_ok += n_ok
        if e["bytes"] > MAX_FILE_BYTES:
            too_big.append(name)
        print(f"{name:20s} {e['sequences']:3d} seq {e['steps']:6d} etapes  ok {n_ok:6d}  "
              f"erreurs {e['steps'] - n_ok:5d}  tronquees {e['truncated_emissions']:3d}  {e['bytes'] / 1e3:7.1f} Ko")
    print(f"total : {tot_seq} sequences, {tot_steps} etapes, {tot_ok} reussies, {tot_steps - tot_ok} en erreur")
    if too_big and args.sequences == SEQUENCES_ON_DISK:
        print(f"TROP GROS (> {MAX_FILE_BYTES} octets) :", ", ".join(too_big))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
