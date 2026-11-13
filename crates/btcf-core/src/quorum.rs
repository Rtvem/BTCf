//! Validator quorum arithmetic (SPEC §7).

use crate::{Error, Result, MAX_VALIDATORS};

/// Number of distinct validator attestations required to act: `floor(2n/3) + 1`.
pub fn threshold(n: usize) -> Result<usize> {
    if n == 0 || n > MAX_VALIDATORS {
        return Err(Error::TooManyValidators);
    }
    Ok(2 * n / 3 + 1)
}

/// Set of attesting validators, as a bitmap over validator indices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Attestations(pub u128);

const _: () = assert!(MAX_VALIDATORS <= 128, "the attestation bitmap holds 128 validators");

impl Attestations {
    /// Records validator `index`. Returns `false` if it had already attested.
    pub fn insert(&mut self, index: usize) -> Result<bool> {
        if index >= MAX_VALIDATORS {
            return Err(Error::TooManyValidators);
        }
        let bit = 1u128 << index;
        let fresh = self.0 & bit == 0;
        self.0 |= bit;
        Ok(fresh)
    }

    pub fn contains(&self, index: usize) -> bool {
        index < MAX_VALIDATORS && self.0 & (1u128 << index) != 0
    }

    pub fn count(&self) -> usize {
        self.0.count_ones() as usize
    }

    pub fn reached(&self, n: usize) -> Result<bool> {
        Ok(self.count() >= threshold(n)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds() {
        let expected = [1, 2, 3, 3, 4, 5, 5, 6, 7, 7, 8, 9, 9, 10, 11, 11];
        for (i, want) in expected.iter().enumerate() {
            assert_eq!(threshold(i + 1), Ok(*want), "n = {}", i + 1);
        }
        assert!(threshold(0).is_err());
        assert_eq!(threshold(100), Ok(67));
        assert!(threshold(MAX_VALIDATORS + 1).is_err());
    }

    #[test]
    fn strict_supermajority() {
        // Two disjoint quorums cannot exist, and a quorum survives f = n - q faults.
        for n in 1..=MAX_VALIDATORS {
            let q = threshold(n).unwrap();
            assert!(2 * q > n, "quorums must intersect");
            assert!(3 * q > 2 * n);
            assert!(q <= n);
        }
    }

    #[test]
    fn duplicates_do_not_count() {
        let mut a = Attestations::default();
        assert_eq!(a.insert(3), Ok(true));
        assert_eq!(a.insert(3), Ok(false));
        assert_eq!(a.count(), 1);
        assert!(a.contains(3) && !a.contains(4));
        assert_eq!(a.insert(MAX_VALIDATORS - 1), Ok(true));
        assert!(a.contains(MAX_VALIDATORS - 1) && a.count() == 2);
        assert!(a.insert(MAX_VALIDATORS).is_err());
        a = Attestations(1 << 3);
        assert_eq!(a.reached(1), Ok(true));
        assert_eq!(a.reached(3), Ok(false));
    }
}
