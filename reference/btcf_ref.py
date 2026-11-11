"""Modèle de référence Python du moteur monétaire BTCf (docs/SPEC.md v0.3, §3-6).

Écrit indépendamment du moteur Rust (`crates/btcf-core`) pour des tests différentiels.
Bibliothèque standard uniquement, entiers uniquement (aucun flottant pour la monnaie).

Deux couches, comme dans le système réel :
- le **moteur** : les champs de SPEC §3 et les règles de §3.1, §4, §5, §6 ;
- la **couche appelant** (ce que le programme Solana tient autour du moteur) : fédération, quorum, points,
  registres des rachats en attente, des tickets de sortie et des soldes de validateurs.
Les contrôles de la couche appelant sont toujours faits **avant** ceux du moteur.

Conventions (voir NOTES.md pour la justification de chaque choix) :
- chaque champ d'état et chaque montant est vérifié dans son type (u64, u128 ou i64) ;
- les expressions intermédiaires sont évaluées en u128, chaque produit vérifié < 2^128 ;
- un échec d'arithmétique vérifiée lève `Overflow` ;
- les opérations sont atomiques : une erreur laisse l'état strictement inchangé.
"""

from __future__ import annotations

from typing import Iterable

# --- Types -----------------------------------------------------------------------------------------------------------

U64_MAX = 2**64 - 1
U128_MAX = 2**128 - 1
I64_MIN = -(2**63)
I64_MAX = 2**63 - 1

# --- Constantes (SPEC §2) --------------------------------------------------------------------------------------------

RATE_DEN = 10**18
MONTHLY_RATE_NUM = 3_273_739_782_198_863
EPOCH_SECONDS = 2_629_800
VALIDATOR_SHARE_BPS = 2_500
BPS_DEN = 10_000
VIRTUAL_SHARES = 1_000_000
VIRTUAL_ASSETS = 1_000_000
UNBONDING_SECONDS = 604_800
MAX_VALIDATORS = 16
MIN_SUPPLY = 100_000
MAX_RESERVE_SATS = 2_100_000_000_000_000
MAX_SUPPLY = 2**62
MAX_FEE_BPS = 100
MAX_UNBONDING_SECONDS = 7_776_000

# --- Erreurs ---------------------------------------------------------------------------------------------------------

# Erreurs du moteur (noms du moteur Rust quand la SPEC ou l'intégrateur les donne).
ENGINE_ERRORS = (
    "Overflow",
    "InvalidParams",
    "EpochAdvanceRequired",
    "EpochNotEnded",
    "ZeroAmount",
    "BelowMinimum",
    "ReserveEmpty",
    "ZeroMint",
    "InsufficientLiquid",
    "SlippageExceeded",
    "BelowSupplyFloor",
    "ReserveCapExceeded",
    "SupplyCapExceeded",
    "ZeroShares",
    "InsufficientShares",
    "StillLocked",
    "NothingToClaim",
    "TooManyValidators",
    "InsufficientReserve",  # write_down_reserve(x > R) : nom non donné par la SPEC (NOTES.md)
)
# Erreurs de la couche appelant (quorum, registres) : le moteur Rust ne les connaît pas.
CALLER_ERRORS = (
    "DuplicateAttester",
    "UnknownValidator",
    "QuorumNotReached",
    "DuplicateValidator",
    "UnknownRedeem",
    "UnknownTicket",
)
ERRORS = ENGINE_ERRORS + CALLER_ERRORS


class LedgerError(Exception):
    """Erreur nommée du protocole. `name` est l'identifiant stable utilisé dans les vecteurs."""

    def __init__(self, name: str, detail: str = ""):
        assert name in ERRORS, name
        super().__init__(f"{name}: {detail}" if detail else name)
        self.name = name


def _u64(x: int) -> int:
    if not 0 <= x <= U64_MAX:
        raise LedgerError("Overflow", "u64")
    return x


def _u128(x: int) -> int:
    if not 0 <= x <= U128_MAX:
        raise LedgerError("Overflow", "u128")
    return x


def _i64(x: int) -> int:
    if not I64_MIN <= x <= I64_MAX:
        raise LedgerError("Overflow", "i64")
    return x


def _mul(a: int, b: int) -> int:
    return _u128(a * b)


def _mul_div(a: int, b: int, d: int) -> int:
    """floor(a·b / d), produit en u128 vérifié."""
    return _mul(a, b) // d


def _ceil_mul_div(a: int, b: int, d: int) -> int:
    """ceil(a·b / d), produit en u128 vérifié."""
    p = _mul(a, b)
    return -(-p // d)


def _check_input(lo: int, hi: int, *xs: int) -> None:
    for x in xs:
        if isinstance(x, bool) or not isinstance(x, int) or not lo <= x <= hi:
            raise ValueError(f"entrée hors type : {x!r}")


def quorum(n: int) -> int:
    """SPEC §7 : q = floor(2n/3) + 1."""
    return 2 * n // 3 + 1


def pending_from_acc(acc_supply_seconds: int) -> int:
    """SPEC §5.1 : pending = floor( floor(acc / L) · MONTHLY_RATE_NUM / RATE_DEN )."""
    return _mul_div(acc_supply_seconds // EPOCH_SECONDS, MONTHLY_RATE_NUM, RATE_DEN)


class Config:
    """Paramètres de configuration bornés (SPEC §2). Hors bornes : `InvalidParams`."""

    FIELDS = (
        "mint_fee_bps",
        "redeem_fee_bps",
        "min_redeem_sats",
        "min_deposit_sats",
        "min_stake",
        "unbonding_seconds",
    )

    def __init__(
        self,
        mint_fee_bps: int = 0,
        redeem_fee_bps: int = 10,
        min_redeem_sats: int = 10_000,
        min_deposit_sats: int = 10_000,
        min_stake: int = 1_000,
        unbonding_seconds: int = UNBONDING_SECONDS,
    ):
        self.mint_fee_bps = mint_fee_bps
        self.redeem_fee_bps = redeem_fee_bps
        self.min_redeem_sats = min_redeem_sats
        self.min_deposit_sats = min_deposit_sats
        self.min_stake = min_stake
        self.unbonding_seconds = unbonding_seconds
        for f in self.FIELDS:
            v = getattr(self, f)
            if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= U64_MAX:
                raise LedgerError("InvalidParams", f)
        if mint_fee_bps > MAX_FEE_BPS or redeem_fee_bps > MAX_FEE_BPS:
            raise LedgerError("InvalidParams", "fee_bps > MAX_FEE_BPS")
        if min_redeem_sats < 1 or min_deposit_sats < 1 or min_stake < 1:
            raise LedgerError("InvalidParams", "min_* < 1")
        if unbonding_seconds > MAX_UNBONDING_SECONDS:
            raise LedgerError("InvalidParams", "unbonding_seconds > MAX_UNBONDING_SECONDS")

    def to_dict(self) -> dict:
        return {f: getattr(self, f) for f in self.FIELDS}


_DICT_FIELDS = ("validator_points", "validator_balances", "redeems", "tickets")


def _atomic(method):
    """Toute erreur restaure l'état antérieur (SPEC §3.1 : atomicité)."""

    def wrapper(self, *args, **kwargs):
        saved = self._snapshot()
        try:
            return method(self, *args, **kwargs)
        except LedgerError:
            self.__dict__.update(saved)
            raise

    wrapper.__name__ = method.__name__
    wrapper.__doc__ = method.__doc__
    return wrapper


class Ledger:
    """État monétaire de SPEC §3 et opérations de SPEC §4-6, plus la couche appelant (§7)."""

    def __init__(self, genesis_ts: int, validators: Iterable[int] = (), config: Config | None = None):
        _check_input(I64_MIN, I64_MAX, genesis_ts)
        self.config = config if config is not None else Config()
        vals = list(validators)
        _check_input(0, U64_MAX, *vals)
        if len(vals) > MAX_VALIDATORS:
            raise LedgerError("TooManyValidators")
        if len(set(vals)) != len(vals):
            raise LedgerError("DuplicateValidator")
        _i64(genesis_ts + EPOCH_SECONDS)
        self.genesis_ts = genesis_ts

        # Moteur (SPEC §3)
        self.reserve_total = 0  # R_tot
        self.reserve_committed = 0  # R_com
        self.supply = 0  # S
        self.pool_assets = 0  # A
        self.pool_shares = 0  # Sh
        self.unvested_rewards = 0  # U
        self.vest_last_ts = genesis_ts
        self.vest_end_ts = genesis_ts
        self.unbonding_total = 0  # B
        self.validator_unclaimed = 0  # V
        self.epoch = 0
        self.epoch_start_ts = genesis_ts
        self.acc_supply_seconds = 0  # u128
        self.last_accrual_ts = genesis_ts

        # Couche appelant
        self.validator_points: dict[int, int] = {v: 0 for v in vals}  # validateurs actifs -> points de l'époque
        self.validator_balances: dict[int, int] = {v: 0 for v in vals}  # tout validateur connu -> part de V
        self.redeems: dict[int, int] = {}  # id -> payout (sats)
        self.tickets: dict[int, tuple[int, int]] = {}  # id -> (montant fsat, unlock)
        self.next_redeem_id = 0
        self.next_ticket_id = 0

    # --- Copie -------------------------------------------------------------------------------------------------------

    def _snapshot(self) -> dict:
        d = dict(self.__dict__)
        for f in _DICT_FIELDS:
            d[f] = dict(d[f])
        return d

    def clone(self) -> "Ledger":
        other = Ledger.__new__(Ledger)
        other.__dict__.update(self._snapshot())
        return other

    # --- Grandeurs dérivées ------------------------------------------------------------------------------------------

    @property
    def epoch_end_ts(self) -> int:
        return _i64(self.epoch_start_ts + EPOCH_SECONDS)

    @property
    def reserve_free(self) -> int:
        """R = R_tot − R_com."""
        return self.reserve_total - self.reserve_committed

    @property
    def pending(self) -> int:
        """Émission courue jusqu'à `last_accrual_ts`."""
        return pending_from_acc(self.acc_supply_seconds)

    @property
    def supply_eff(self) -> int:
        """S_eff = S + pending (à `last_accrual_ts`)."""
        return self.supply + self.pending

    @property
    def liquid(self) -> int:
        """liquid = S − A − U − B − V."""
        x = self.supply - self.pool_assets - self.unvested_rewards - self.unbonding_total - self.validator_unclaimed
        assert x >= 0, "I2 violé : liquid < 0"
        return x

    def view_at(self, now: int) -> "Ledger":
        """Copie provisionnée et acquise jusqu'à min(now, fin d'époque), sans modifier `self` ni exiger que
        l'époque soit avancée (lecture hors chaîne)."""
        other = self.clone()
        t = min(max(now, other.last_accrual_ts), other.epoch_end_ts)
        other._accrue_to(t)
        other._sync_vesting(t)
        return other

    def coverage(self, now: int) -> tuple[int, int]:
        """P = R / S_eff au temps `now`, sous forme de fraction (numérateur, dénominateur)."""
        v = self.view_at(now)
        return v.reserve_free, v.supply_eff

    def share_price(self) -> tuple[int, int]:
        """Prix de la part (A + VA) / (Sh + VS), fraction."""
        return self.pool_assets + VIRTUAL_ASSETS, self.pool_shares + VIRTUAL_SHARES

    # --- Primitives du moteur ----------------------------------------------------------------------------------------

    def _clamp(self, now: int) -> int:
        """SPEC §3.1 : horloge monotone."""
        _check_input(I64_MIN, I64_MAX, now)
        return max(now, self.last_accrual_ts)

    def _touch(self, now: int) -> int:
        """SPEC §3.1 : (1) époque échue → erreur ; (2) provision ; (3) acquisition. Retourne `now` borné."""
        now = self._clamp(now)
        if now >= self.epoch_end_ts:
            raise LedgerError("EpochAdvanceRequired")
        self._accrue_to(now)
        self._sync_vesting(now)
        return now

    def _accrue_to(self, t: int) -> None:
        """SPEC §5.1 : acc += S · (t − last). `t` est déjà borné à [last_accrual_ts, fin d'époque]."""
        dt = t - self.last_accrual_ts
        assert 0 <= dt <= EPOCH_SECONDS
        self.acc_supply_seconds = _u128(self.acc_supply_seconds + _mul(self.supply, dt))
        self.last_accrual_ts = t

    def _sync_vesting(self, now: int) -> None:
        """SPEC §6 : acquisition linéaire de U jusqu'à vest_end_ts."""
        t = min(now, self.vest_end_ts)
        if t == self.vest_end_ts:
            rel = self.unvested_rewards
        else:
            rel = _mul_div(self.unvested_rewards, t - self.vest_last_ts, self.vest_end_ts - self.vest_last_ts)
        self.pool_assets = _u64(self.pool_assets + rel)
        self.unvested_rewards = _u64(self.unvested_rewards - rel)
        self.vest_last_ts = t

    def _mint_amount(self, net: int) -> int:
        """SPEC §4.1/§4.2 : fsat émis pour `net` sats au cours du moment (R = réserve libre courante)."""
        if self.supply == 0:
            return net
        r = self.reserve_free
        if r == 0:
            raise LedgerError("ReserveEmpty")
        return _u64(_mul_div(net, _u64(self.supply_eff), r))

    def _check_supply_cap(self) -> None:
        if self.supply + self.pending > MAX_SUPPLY:
            raise LedgerError("SupplyCapExceeded")

    # --- Primitives de la couche appelant ----------------------------------------------------------------------------

    def _attest(self, attesters: list[int]) -> list[int]:
        if len(set(attesters)) != len(attesters):
            raise LedgerError("DuplicateAttester")
        for a in attesters:
            if a not in self.validator_points:
                raise LedgerError("UnknownValidator")
        if len(attesters) < quorum(len(self.validator_points)):
            raise LedgerError("QuorumNotReached")
        return attesters

    def _award_points(self, attesters: list[int]) -> None:
        for a in attesters:
            self.validator_points[a] = _u64(self.validator_points[a] + 1)

    # --- Opérations qui touchent l'état (SPEC §3.1) ------------------------------------------------------------------

    @_atomic
    def accrue(self, now: int) -> dict:
        """Lecture de cours (`preview`) : `touch(now)` seul."""
        self._touch(now)
        return {}

    @_atomic
    def deposit(self, now: int, sats: int, attesters: list[int]) -> dict:
        """SPEC §4.1 : dépôt de `sats` confirmés, attesté par le quorum."""
        _check_input(0, U64_MAX, sats)
        self._attest(attesters)
        self._touch(now)
        if sats < self.config.min_deposit_sats:
            raise LedgerError("BelowMinimum")
        fee = _ceil_mul_div(sats, self.config.mint_fee_bps, BPS_DEN)
        net = sats - fee
        m = self._mint_amount(net)
        if m == 0:
            raise LedgerError("ZeroMint")
        self.reserve_total = _u64(self.reserve_total + sats)
        if self.reserve_total > MAX_RESERVE_SATS:
            raise LedgerError("ReserveCapExceeded")
        self.supply = _u64(self.supply + m)
        self._check_supply_cap()
        self._award_points(attesters)
        return {"minted": m, "fee": fee}

    @_atomic
    def request_redeem(self, now: int, amount: int, min_sats_out: int = 0) -> dict:
        """SPEC §4.2 : brûle `amount` fsat et fige la créance `payout` en sats."""
        _check_input(0, U64_MAX, amount, min_sats_out)
        self._touch(now)
        if amount == 0:
            raise LedgerError("ZeroAmount")
        if amount > self.liquid:
            raise LedgerError("InsufficientLiquid")
        gross = _mul_div(amount, self.reserve_free, _u64(self.supply_eff))
        fee = _ceil_mul_div(gross, self.config.redeem_fee_bps, BPS_DEN)
        payout = gross - fee
        if payout < self.config.min_redeem_sats:
            raise LedgerError("BelowMinimum")
        if payout < min_sats_out:
            raise LedgerError("SlippageExceeded")
        if 0 < self.supply - amount < MIN_SUPPLY:
            raise LedgerError("BelowSupplyFloor")
        self.supply = _u64(self.supply - amount)
        self.reserve_committed = _u64(self.reserve_committed + payout)
        rid = self.next_redeem_id
        self.next_redeem_id = _u64(rid + 1)
        self.redeems[rid] = payout
        return {"id": rid, "payout": payout, "fee": fee}

    @_atomic
    def refund_redeem(self, now: int, redeem_id: int, attesters: list[int]) -> dict:
        """SPEC §4.2 : remboursement au cours du moment, comme un dépôt sans frais (R avant libération)."""
        self._attest(attesters)
        if redeem_id not in self.redeems:
            raise LedgerError("UnknownRedeem")
        self._touch(now)
        payout = self.redeems[redeem_id]
        m = self._mint_amount(payout)
        if m == 0:
            raise LedgerError("ZeroMint")
        del self.redeems[redeem_id]
        self.reserve_committed = _u64(self.reserve_committed - payout)
        self.supply = _u64(self.supply + m)
        self._check_supply_cap()
        return {"minted": m, "payout": payout}

    @_atomic
    def stake(self, now: int, amount: int) -> dict:
        """SPEC §6 : dépôt de `amount` fsat dans le pool contre `shares` sBTCf."""
        _check_input(0, U64_MAX, amount)
        self._touch(now)
        if amount < self.config.min_stake:
            raise LedgerError("BelowMinimum")
        if amount > self.liquid:
            raise LedgerError("InsufficientLiquid")
        sh = _mul_div(amount, self.pool_shares + VIRTUAL_SHARES, self.pool_assets + VIRTUAL_ASSETS)
        if sh == 0:
            raise LedgerError("ZeroShares")
        self.pool_assets = _u64(self.pool_assets + amount)
        self.pool_shares = _u64(self.pool_shares + _u64(sh))
        return {"shares": sh}

    @_atomic
    def request_unstake(self, now: int, shares: int) -> dict:
        """SPEC §6 : demande de sortie ; montant figé dans un ticket ; reliquat brûlé si Sh devient nul."""
        _check_input(0, U64_MAX, shares)
        now = self._touch(now)
        if shares == 0:
            raise LedgerError("ZeroAmount")
        if shares > self.pool_shares:
            raise LedgerError("InsufficientShares")
        a = _mul_div(shares, self.pool_assets + VIRTUAL_ASSETS, self.pool_shares + VIRTUAL_SHARES)
        self.pool_assets = _u64(self.pool_assets - a)
        self.pool_shares = _u64(self.pool_shares - shares)
        self.unbonding_total = _u64(self.unbonding_total + a)
        unlock = _i64(now + self.config.unbonding_seconds)
        burned = 0
        if self.pool_shares == 0:
            burned = self.pool_assets + self.unvested_rewards
            self.supply = _u64(self.supply - burned)
            self.pool_assets = 0
            self.unvested_rewards = 0
        tid = self.next_ticket_id
        self.next_ticket_id = _u64(tid + 1)
        self.tickets[tid] = (a, unlock)
        return {"id": tid, "amount": a, "unlock": unlock, "burned": burned}

    # --- Opérations qui ne touchent pas l'état (SPEC §3.1) -----------------------------------------------------------

    @_atomic
    def settle_redeem(self, now: int, redeem_id: int, attesters: list[int]) -> dict:
        """SPEC §4.2 : règlement Bitcoin attesté ; la réserve diminue d'exactement `payout`."""
        _check_input(I64_MIN, I64_MAX, now)
        self._attest(attesters)
        if redeem_id not in self.redeems:
            raise LedgerError("UnknownRedeem")
        payout = self.redeems.pop(redeem_id)
        self.reserve_total = _u64(self.reserve_total - payout)
        self.reserve_committed = _u64(self.reserve_committed - payout)
        self._award_points(attesters)
        return {"payout": payout}

    @_atomic
    def claim_unstake(self, now: int, ticket_id: int) -> dict:
        """SPEC §6 : retrait du ticket ; `now` brut comparé à `unlock`."""
        _check_input(I64_MIN, I64_MAX, now)
        if ticket_id not in self.tickets:
            raise LedgerError("UnknownTicket")
        a, unlock = self.tickets[ticket_id]
        if now < unlock:
            raise LedgerError("StillLocked")
        del self.tickets[ticket_id]
        self.unbonding_total = _u64(self.unbonding_total - a)
        return {"amount": a}

    @_atomic
    def claim_validator(self, now: int, validator: int) -> dict:
        """Retrait par un validateur (actif ou retiré) de toute sa part de V."""
        _check_input(I64_MIN, I64_MAX, now)
        if validator not in self.validator_balances:
            raise LedgerError("UnknownValidator")
        amt = self.validator_balances[validator]
        if amt == 0:
            raise LedgerError("NothingToClaim")
        self.validator_balances[validator] = 0
        self.validator_unclaimed = _u64(self.validator_unclaimed - amt)
        return {"amount": amt}

    @_atomic
    def write_down_reserve(self, now: int, sats: int, attesters: list[int]) -> dict:
        """SPEC §4.4 : dépréciation votée, `sats ≤ R`."""
        _check_input(I64_MIN, I64_MAX, now)
        _check_input(0, U64_MAX, sats)
        self._attest(attesters)
        if sats > self.reserve_free:
            raise LedgerError("InsufficientReserve")
        self.reserve_total = _u64(self.reserve_total - sats)
        self._award_points(attesters)
        return {}

    @_atomic
    def write_up_reserve(self, now: int, sats: int, attesters: list[int]) -> dict:
        """SPEC §4.4 : réévaluation votée ; n'émet rien."""
        _check_input(I64_MIN, I64_MAX, now)
        _check_input(0, U64_MAX, sats)
        self._attest(attesters)
        self.reserve_total = _u64(self.reserve_total + sats)
        if self.reserve_total > MAX_RESERVE_SATS:
            raise LedgerError("ReserveCapExceeded")
        self._award_points(attesters)
        return {}

    @_atomic
    def set_validators(self, now: int, validators: list[int], attesters: list[int]) -> dict:
        """Action de gouvernance (§7) : remplace l'ensemble actif. Les attestants gagnent 1 point ;
        les validateurs conservés gardent leurs points, les nouveaux partent de 0, les retirés perdent les leurs."""
        _check_input(I64_MIN, I64_MAX, now)
        _check_input(0, U64_MAX, *validators)
        self._attest(attesters)
        if len(validators) > MAX_VALIDATORS:
            raise LedgerError("TooManyValidators")
        if len(set(validators)) != len(validators):
            raise LedgerError("DuplicateValidator")
        self._award_points(attesters)
        self.validator_points = {v: self.validator_points.get(v, 0) for v in validators}
        for v in validators:
            self.validator_balances.setdefault(v, 0)
        return {}

    # --- Changement d'époque -----------------------------------------------------------------------------------------

    @_atomic
    def advance_epoch(self, now: int) -> dict:
        """SPEC §5.2 : clôt l'époque courante (une seule par appel) et distribue son émission."""
        now = self._clamp(now)
        end = self.epoch_end_ts
        if now < end:
            raise LedgerError("EpochNotEnded")
        self._accrue_to(end)
        pending = self.pending
        assert self.supply <= MAX_SUPPLY, "I11 violé"
        e = min(pending, MAX_SUPPLY - self.supply)
        e_v = _mul_div(e, VALIDATOR_SHARE_BPS, BPS_DEN)
        e_s = e - e_v

        points = dict(sorted(self.validator_points.items()))
        payouts: dict[int, int] = {}
        paid = 0
        if points:
            total = sum(points.values())
            weights = points if total > 0 else {v: 1 for v in points}
            total = _u128(sum(weights.values()))
            for v, w in weights.items():
                pay = _mul_div(e_v, w, total)
                payouts[v] = pay
                self.validator_balances[v] = _u64(self.validator_balances[v] + pay)
                paid += pay
        self.validator_unclaimed = _u64(self.validator_unclaimed + paid)
        self.supply = _u64(self.supply + paid)

        self.pool_assets = _u64(self.pool_assets + self.unvested_rewards)
        self.unvested_rewards = 0
        staked = 0
        if self.pool_shares > 0:
            staked = e_s
            self.unvested_rewards = e_s
            self.supply = _u64(self.supply + e_s)

        self.epoch = _u64(self.epoch + 1)
        self.epoch_start_ts = end
        self.acc_supply_seconds = 0
        self.last_accrual_ts = end
        self.vest_last_ts = end
        self.vest_end_ts = _i64(end + EPOCH_SECONDS)
        self.validator_points = {v: 0 for v in points}
        return {
            "pending": pending,
            "emission": e,
            "validator_paid": paid,
            "staker_emitted": staked,
            "points": points,
            "payouts": payouts,
        }

    # --- Répartiteur et sérialisation --------------------------------------------------------------------------------

    def apply(self, op: dict) -> dict:
        """Applique une opération décrite par un dict d'entiers Python (format des vecteurs, décodé)."""
        kind = op["op"]
        now = op["now"]
        if kind == "deposit":
            return self.deposit(now, op["sats"], op["attesters"])
        if kind == "request_redeem":
            return self.request_redeem(now, op["amount"], op["min_sats_out"])
        if kind == "settle_redeem":
            return self.settle_redeem(now, op["id"], op["attesters"])
        if kind == "refund_redeem":
            return self.refund_redeem(now, op["id"], op["attesters"])
        if kind == "stake":
            return self.stake(now, op["amount"])
        if kind == "request_unstake":
            return self.request_unstake(now, op["shares"])
        if kind == "claim_unstake":
            return self.claim_unstake(now, op["id"])
        if kind == "claim_validator":
            return self.claim_validator(now, op["validator"])
        if kind == "write_down_reserve":
            return self.write_down_reserve(now, op["sats"], op["attesters"])
        if kind == "write_up_reserve":
            return self.write_up_reserve(now, op["sats"], op["attesters"])
        if kind == "set_validators":
            return self.set_validators(now, op["validators"], op["attesters"])
        if kind == "accrue":
            return self.accrue(now)
        if kind == "advance_epoch":
            return self.advance_epoch(now)
        raise ValueError(f"opération inconnue : {kind}")

    def state(self) -> dict:
        """État complet (entiers Python). `reserve_free`, `pending`, `supply_eff`, `liquid` sont dérivés."""
        return {
            "reserve_total": self.reserve_total,
            "reserve_committed": self.reserve_committed,
            "supply": self.supply,
            "pool_assets": self.pool_assets,
            "pool_shares": self.pool_shares,
            "unvested_rewards": self.unvested_rewards,
            "vest_last_ts": self.vest_last_ts,
            "vest_end_ts": self.vest_end_ts,
            "unbonding_total": self.unbonding_total,
            "validator_unclaimed": self.validator_unclaimed,
            "epoch": self.epoch,
            "epoch_start_ts": self.epoch_start_ts,
            "acc_supply_seconds": self.acc_supply_seconds,
            "last_accrual_ts": self.last_accrual_ts,
            "reserve_free": self.reserve_free,
            "pending": self.pending,
            "supply_eff": self.supply_eff,
            "liquid": self.liquid,
            "validator_points": dict(sorted(self.validator_points.items())),
            "validator_balances": dict(sorted(self.validator_balances.items())),
            "redeems": dict(sorted(self.redeems.items())),
            "tickets": {k: list(v) for k, v in sorted(self.tickets.items())},
            "next_redeem_id": self.next_redeem_id,
            "next_ticket_id": self.next_ticket_id,
        }
