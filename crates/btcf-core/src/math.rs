//! Checked integer helpers. Every monetary computation goes through these: no floats, no wrapping,
//! no silent truncation.

use crate::Error;

/// `floor(a * b / d)` computed in 128 bits.
pub fn mul_div_floor(a: u64, b: u64, d: u64) -> Result<u64, Error> {
    if d == 0 {
        return Err(Error::DivisionByZero);
    }
    // u64 * u64 always fits in u128.
    let q = (a as u128) * (b as u128) / (d as u128);
    u64::try_from(q).map_err(|_| Error::Overflow)
}

/// `ceil(a * b / d)` computed in 128 bits.
pub fn mul_div_ceil(a: u64, b: u64, d: u64) -> Result<u64, Error> {
    if d == 0 {
        return Err(Error::DivisionByZero);
    }
    let n = (a as u128) * (b as u128);
    let d = d as u128;
    let q = n / d + u128::from(n % d != 0);
    u64::try_from(q).map_err(|_| Error::Overflow)
}

pub fn add(a: u64, b: u64) -> Result<u64, Error> {
    a.checked_add(b).ok_or(Error::Overflow)
}

/// Subtraction that must never underflow if the accounting is sound.
pub fn sub(a: u64, b: u64) -> Result<u64, Error> {
    a.checked_sub(b).ok_or(Error::AccountingViolation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding_directions() {
        assert_eq!(mul_div_floor(7, 3, 2), Ok(10));
        assert_eq!(mul_div_ceil(7, 3, 2), Ok(11));
        assert_eq!(mul_div_floor(6, 3, 2), Ok(9));
        assert_eq!(mul_div_ceil(6, 3, 2), Ok(9));
        assert_eq!(mul_div_ceil(0, 3, 2), Ok(0));
    }

    #[test]
    fn errors_instead_of_wrapping() {
        assert_eq!(mul_div_floor(u64::MAX, 2, 1), Err(Error::Overflow));
        assert_eq!(mul_div_floor(u64::MAX, u64::MAX, u64::MAX), Ok(u64::MAX));
        assert_eq!(mul_div_floor(1, 1, 0), Err(Error::DivisionByZero));
        assert_eq!(add(u64::MAX, 1), Err(Error::Overflow));
        assert_eq!(sub(0, 1), Err(Error::AccountingViolation));
    }
}
