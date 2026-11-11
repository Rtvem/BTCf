# Notes d'implémentation du modèle de référence (`btcf_ref.py`)

Ce fichier documente des **choix déjà présents dans le code** (`btcf_ref.py`, `gen_vectors.py`, `vectors/FORMAT.md`)
que `docs/SPEC.md` v0.3 ne nomme pas ou ne fixe pas. Il n'introduit aucune règle nouvelle.

## 1. `InsufficientReserve`

La SPEC §4.4 exige `x ≤ R` pour `write_down_reserve(x)` mais **ne nomme pas l'erreur** émise quand `x > R`.
Le modèle utilise le nom de moteur `InsufficientReserve` — voir `Ledger.write_down_reserve` (contrôle
`if sats > self.reserve_free`) et la constante `ENGINE_ERRORS` dans `btcf_ref.py` (commentaire « nom non donné par
la SPEC »). C'est le nom attendu dans les vecteurs (`vectors/FORMAT.md`, table « Erreurs ») ; les tests différentiels
Rust doivent faire correspondre ce nom.

## 2. Ordre `Overflow` contre plafonds (profil `u64_edges`)

Choix codé : **l'arithmétique vérifiée passe avant les plafonds de protocole**. Un débordement de type (`Overflow`,
via `_u64` / `_u128` / `_i64` / `_mul`) est une violation de représentation et interrompt l'opération avant l'évaluation
des plafonds métier (`ReserveCapExceeded`, `SupplyCapExceeded`), qui s'appliquent à une valeur de type correct.

Ordres effectifs, tels que codés et décrits dans `vectors/FORMAT.md` (« Ordre des contrôles du modèle ») :

- `Ledger.deposit` : `BelowMinimum` → `ReserveEmpty` → `Overflow` (m hors u64) → `ZeroMint` →
  `Overflow` (R_tot hors u64) → `ReserveCapExceeded` → `SupplyCapExceeded` ;
- `Ledger.write_up_reserve` : `Overflow` (R_tot hors u64) → `ReserveCapExceeded`.

Le profil `u64_edges` de `gen_vectors.py` existe précisément pour épingler ces cas ambigus (montants proches de
2⁶³ et 2⁶⁴) : l'ordre ci-dessus est la référence à faire correspondre côté Rust.

## 3. Ordres des contrôles

**Fixés par la SPEC :**

- `touch` (§3.1) : `EpochAdvanceRequired` si `now ≥ fin_époque`, puis provision de l'émission (§5.1), puis acquisition
  des récompenses (§6) — codé dans `Ledger._touch`. Conséquence : pour toute opération qui touche l'état,
  `EpochAdvanceRequired` précède tout contrôle de paramètre ;
- `request_redeem` (§4.2, « Ordre des contrôles ») : `ZeroAmount` → `InsufficientLiquid` → `BelowMinimum` →
  `SlippageExceeded` → `BelowSupplyFloor` — codé dans `Ledger.request_redeem`.

**Choix d'implémentation, déjà codés dans `btcf_ref.py` (ne pas modifier sans réviser les vecteurs) :**

- couche appelant avant moteur, et dans `Ledger._attest` : `DuplicateAttester` → `UnknownValidator` →
  `QuorumNotReached` ;
- registres avant le moteur : `UnknownRedeem` dans `settle_redeem` et `refund_redeem`, `UnknownTicket` dans
  `claim_unstake` (avant `StillLocked`), `UnknownValidator` dans `claim_validator`, `DuplicateValidator` dans
  `set_validators` ;
- `deposit` : `BelowMinimum` → `ReserveEmpty` → `Overflow` → `ZeroMint` → `Overflow` → `ReserveCapExceeded` →
  `SupplyCapExceeded` (détail au §2) ;
- `refund_redeem` : attestations et `UnknownRedeem` avant `touch`, puis `ReserveEmpty` → `Overflow` → `ZeroMint` →
  `SupplyCapExceeded` ;
- `stake` : `BelowMinimum` → `InsufficientLiquid` → `ZeroShares` ;
- `request_unstake` : `ZeroAmount` → `InsufficientShares` ;
- `write_down_reserve` : attestations puis `InsufficientReserve` (§1) ;
- `write_up_reserve` : `Overflow` → `ReserveCapExceeded` (§2) ;
- `set_validators` : `TooManyValidators` → `DuplicateValidator`.

Toute divergence Rust sur ces ordres est un choix d'implémentation à arbitrer, pas une violation de la SPEC.
