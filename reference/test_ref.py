"""Rejoue les vecteurs de test BTCf et vérifie les invariants monétaires (bibliothèque standard uniquement).

Usage :
    python test_ref.py

1. Rejoue chaque fichier `vectors/<profil>.json` à travers `btcf_ref.Ledger`, en décoder avec `gen_vectors.dec_op`.
   La séquence démarre comme dans `generate_sequence` : `Ledger(genesis, validators, config)`. Pour chaque étape,
   le nom d'erreur, ou le couple (`ok`, état) encodé, doit correspondre au fichier ; un échec doit laisser l'état
   inchangé (atomicité, SPEC §3.1).
2. Sans rien écrire, régénère 26 séquences par profil (indices 0..25) via `gen_vectors.generate_sequence` et vérifie,
   après chaque étape réussie, sur l'état entier :
       reserve_committed ≤ reserve_total ;
       reserve_total ≤ MAX_RESERVE_SATS ;
       supply ≤ MAX_SUPPLY ;
       supply = liquid + pool_assets + unvested_rewards + unbonding_total + validator_unclaimed.
   Une étape en échec doit laisser l'état inchangé.

Affiche un court résumé et sort 0 en cas de succès, 1 à la première divergence (profil, séquence, étape, différence).
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import btcf_ref as ref
import gen_vectors
from gen_vectors import enc
from btcf_ref import MAX_RESERVE_SATS, MAX_SUPPLY

VECTORS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")
SEQUENCES_IN_MEMORY = 26


class Mismatch(Exception):
    """Première divergence trouvée. Le message porte profil, séquence, étape et différence."""


def _first_diff(a, b) -> str:
    """Description de la première différence entre deux structures décodées/encodées ('' si identiques)."""
    if type(a) is not type(b):
        return f"types {type(a).__name__} != {type(b).__name__} ({a!r} vs {b!r})"
    if isinstance(a, dict):
        ka, kb = set(a), set(b)
        if ka != kb:
            return (f"clés absentes de la seconde : {sorted(map(str, ka - kb))} ; "
                    f"clés absentes de la première : {sorted(map(str, kb - ka))}")
        for k in sorted(ka, key=str):
            d = _first_diff(a[k], b[k])
            if d:
                return f"[{k}] {d}"
        return ""
    if isinstance(a, list):
        if len(a) != len(b):
            return f"longueurs {len(a)} != {len(b)}"
        for i, (x, y) in enumerate(zip(a, b)):
            d = _first_diff(x, y)
            if d:
                return f"[{i}] {d}"
        return ""
    if a != b:
        return f"{a!r} != {b!r}"
    return ""


class _CheckedLedger(ref.Ledger):
    """Ledger qui retient l'état complet d'avant chaque `apply`, pour vérifier l'atomicité."""

    def apply(self, op):
        self._before = self.state()
        return super().apply(op)


# --- 1. Rejeu des vecteurs sur disque --------------------------------------------------------------------------------


def replay_profile(fname: str) -> tuple[int, int, int]:
    """Rejoue un fichier de vecteurs. Retourne (séquences, étapes réussies, étapes en erreur)."""
    path = os.path.join(VECTORS_DIR, fname)
    with open(path, "r", encoding="ascii") as f:
        doc = json.load(f)
    profile = doc["profile"]

    def fail(seq_name: str, i: int, what: str):
        raise Mismatch(f"profil {profile}, séquence {seq_name}, étape {i} : {what}")

    n_seq = n_ok = n_err = 0
    for seq in doc["sequences"]:
        n_seq += 1
        genesis = int(seq["genesis_ts"])
        config = ref.Config(**{k: int(v) for k, v in seq["config"].items()})
        validators = [int(v) for v in seq["validators"]]
        led = ref.Ledger(genesis, validators, config)
        d = _first_diff(enc(led.state()), seq["initial_state"])
        if d:
            fail(seq["name"], -1, f"état initial différent : {d}")
        for i, step in enumerate(seq["steps"]):
            op = gen_vectors.dec_op(step["op"])
            saved = led._snapshot()
            try:
                ok = led.apply(op)
            except ref.LedgerError as e:
                if led._snapshot() != saved:
                    fail(seq["name"], i, "état modifié après une erreur (atomicité violée)")
                if step.get("error") != e.name:
                    fail(seq["name"], i, f"erreur attendue {step.get('error')!r}, obtenue {e.name!r}")
                n_err += 1
            else:
                if "error" in step:
                    fail(seq["name"], i, f"échec attendu {step['error']!r}, opération réussie")
                d = _first_diff(enc(ok), step["ok"])
                if d:
                    fail(seq["name"], i, f"résultat ok différent : {d}")
                d = _first_diff(enc(led.state()), step["state"])
                if d:
                    fail(seq["name"], i, f"état différent : {d}")
                n_ok += 1
    return n_seq, n_ok, n_err


def replay_all() -> tuple[int, int, int]:
    """Rejoue les 10 profils. Retourne (séquences, étapes réussies, étapes en erreur) cumulés."""
    tot_seq = tot_ok = tot_err = 0
    for p in gen_vectors.PROFILES:
        fname = p["name"] + ".json"
        n_seq, n_ok, n_err = replay_profile(fname)
        tot_seq += n_seq
        tot_ok += n_ok
        tot_err += n_err
        print(f"rejeu    {p['name']:14s} {n_seq:2d} sequences  ok {n_ok:5d}  erreurs {n_err:4d}")
    return tot_seq, tot_ok, tot_err


# --- 2. Séquences régénérées en mémoire ------------------------------------------------------------------------------


def check_generated() -> tuple[int, int, int]:
    """Régénère 26 séquences par profil (indices 0..25) et vérifie les invariants. Ne écrit aucun fichier."""
    old_ledger = gen_vectors.Ledger
    gen_vectors.Ledger = _CheckedLedger
    counts = {"seq": 0, "ok": 0, "err": 0}
    try:
        for pi, p in enumerate(gen_vectors.PROFILES):
            for si in range(SEQUENCES_IN_MEMORY):
                state = {"step": -1}

                def on_step(led: _CheckedLedger, op: dict, ok, error, _pi=pi, _si=si):
                    state["step"] += 1
                    i = state["step"]
                    where = f"profil {p['name']}, séquence {_si:02d}, étape {i}"

                    def bad(what: str):
                        raise Mismatch(f"{where} : {what}")

                    if error is None:
                        counts["ok"] += 1
                        if led.reserve_committed > led.reserve_total:
                            bad(f"reserve_committed ({led.reserve_committed}) > reserve_total ({led.reserve_total})")
                        if led.reserve_total > MAX_RESERVE_SATS:
                            bad(f"reserve_total ({led.reserve_total}) > MAX_RESERVE_SATS ({MAX_RESERVE_SATS})")
                        if led.supply > MAX_SUPPLY:
                            bad(f"supply ({led.supply}) > MAX_SUPPLY ({MAX_SUPPLY})")
                        rhs = (led.liquid + led.pool_assets + led.unvested_rewards
                               + led.unbonding_total + led.validator_unclaimed)
                        if led.supply != rhs:
                            bad(f"supply ({led.supply}) != liquid + pool_assets + unvested_rewards "
                                f"+ unbonding_total + validator_unclaimed ({rhs})")
                    else:
                        counts["err"] += 1
                        if led.state() != led._before:
                            bad(f"état modifié après l'erreur {error} (atomicité violée)")

                gen_vectors.generate_sequence(pi, si, on_step=on_step)
                counts["seq"] += 1
    finally:
        gen_vectors.Ledger = old_ledger
    return counts["seq"], counts["ok"], counts["err"]


def main(argv=None) -> int:
    try:
        r_seq, r_ok, r_err = replay_all()
        g_seq, g_ok, g_err = check_generated()
    except Mismatch as m:
        print(f"ECHEC : {m}")
        return 1
    print(f"rejeu    : {r_seq} sequences, {r_ok} etapes reussies, {r_err} en erreur — conformes")
    print(f"genere   : {g_seq} sequences ({g_ok} etapes reussies, {g_err} en erreur), "
          f"invariants et atomicite verifies")
    return 0


if __name__ == "__main__":
    sys.exit(main())
