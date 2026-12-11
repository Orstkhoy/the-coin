//! Bitcoin Core-compatible 256-bit Proof-of-Work compact targets (`nBits`),
//! difficulty retargeting (clamped 4x), and cumulative chainwork (`GetBlockProof`).

use crate::crypto::Hash256;

/// Big-endian 256-bit unsigned integer (`[u64; 4]` with index 0 = most significant word).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([0, 0, 0, 1]);
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    pub fn from_u64(v: u64) -> Self {
        Self([0, 0, 0, v])
    }

    pub fn from_be_bytes(bytes: &Hash256) -> Self {
        let w0 = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
        let w1 = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        let w2 = u64::from_be_bytes(bytes[16..24].try_into().unwrap());
        let w3 = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
        Self([w0, w1, w2, w3])
    }

    pub fn to_be_bytes(self) -> Hash256 {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[0].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[1].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[2].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[3].to_be_bytes());
        out
    }

    pub fn is_zero(self) -> bool {
        self == Self::ZERO
    }

    pub fn saturating_add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in (0..4).rev() {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        if carry > 0 {
            Self::MAX
        } else {
            Self(out)
        }
    }

    pub fn shl(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for i in 0..4 {
            if i + word_shift < 4 {
                out[i] |= self.0[i + word_shift] << bit_shift;
            }
            if bit_shift > 0 && i + word_shift + 1 < 4 {
                out[i] |= self.0[i + word_shift + 1] >> (64 - bit_shift);
            }
        }
        Self(out)
    }

    pub fn shr(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for i in (0..4).rev() {
            if i >= word_shift {
                out[i] |= self.0[i - word_shift] >> bit_shift;
            }
            if bit_shift > 0 && i > word_shift {
                out[i] |= self.0[i - word_shift - 1] << (64 - bit_shift);
            }
        }
        Self(out)
    }

    pub fn mul_u64(self, rhs: u64) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in (0..4).rev() {
            let prod = self.0[i] as u128 * rhs as u128 + carry;
            out[i] = prod as u64;
            carry = prod >> 64;
        }
        if carry > 0 {
            Self::MAX
        } else {
            Self(out)
        }
    }

    pub fn div_u64(self, rhs: u64) -> Self {
        self.div_rem_u64(rhs).0
    }

    fn div_rem_u64(self, rhs: u64) -> (Self, u64) {
        assert!(rhs != 0, "division by zero");
        let mut out = [0u64; 4];
        let mut rem = 0u128;
        for i in 0..4 {
            let cur = (rem << 64) | (self.0[i] as u128);
            out[i] = (cur / rhs as u128) as u64;
            rem = cur % rhs as u128;
        }
        (Self(out), rem as u64)
    }

    /// Integer division `self / rhs` (binary long division, exact for 256-bit targets).
    pub fn div_u256(self, rhs: Self) -> Self {
        assert!(!rhs.is_zero(), "division by zero");
        if self < rhs {
            return Self::ZERO;
        }
        let mut quotient = Self::ZERO;
        let mut remainder = Self::ZERO;
        for bit in (0..256).rev() {
            remainder = remainder.shl(1);
            let word_idx = 3 - (bit / 64);
            let bit_idx = bit % 64;
            if (self.0[word_idx] >> bit_idx) & 1 == 1 {
                remainder.0[3] |= 1;
            }
            if remainder >= rhs {
                remainder = remainder.sub_unchecked(rhs);
                quotient.0[word_idx] |= 1u64 << bit_idx;
            }
        }
        quotient
    }

    fn sub_unchecked(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for i in (0..4).rev() {
            let diff = self.0[i] as i128 - rhs.0[i] as i128 - borrow;
            if diff < 0 {
                out[i] = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = diff as u64;
                borrow = 0;
            }
        }
        Self(out)
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.to_be_bytes())
    }

    /// Parse the big-endian hex form produced by [`U256::to_hex`].
    pub fn from_hex(s: &str) -> Option<Self> {
        let raw = hex::decode(s.trim().trim_start_matches("0x")).ok()?;
        if raw.len() > 32 {
            return None;
        }
        let mut padded = [0u8; 32];
        padded[32 - raw.len()..].copy_from_slice(&raw);
        Some(Self::from_be_bytes(&padded))
    }
}

/// Expand Bitcoin's compact `nBits` representation into a full 256-bit target.
/// Format: top byte = exponent (number of bytes), lower 3 bytes = mantissa.
pub fn bits_to_target(bits: u32) -> U256 {
    let exponent = bits >> 24;
    let mantissa = bits & 0x007f_ffff;
    if bits & 0x0080_0000 != 0 {
        // Negative target is invalid in Bitcoin consensus.
        return U256::ZERO;
    }
    // Reject 256-bit overflow per Bitcoin Core's arith_uint256::SetCompact.
    if mantissa != 0
        && (exponent > 34
            || (mantissa > 0xff && exponent > 33)
            || (mantissa > 0xffff && exponent > 32))
    {
        return U256::ZERO;
    }
    let val = U256::from_u64(mantissa as u64);
    if exponent <= 3 {
        val.shr(8 * (3 - exponent))
    } else {
        val.shl(8 * (exponent - 3))
    }
}

/// Compress a 256-bit target back into Bitcoin's compact `nBits` representation.
pub fn target_to_bits(target: U256) -> u32 {
    let bytes = target.to_be_bytes();
    let Some(first_nz) = bytes.iter().position(|&b| b != 0) else {
        return 0;
    };
    let mut size = (32 - first_nz) as u32;
    let mut compact: u32 = if size <= 3 {
        let mut v = 0u32;
        for &b in &bytes[first_nz..] {
            v = (v << 8) | (b as u32);
        }
        v << (8 * (3 - size))
    } else {
        ((bytes[first_nz] as u32) << 16)
            | ((bytes[first_nz + 1] as u32) << 8)
            | (bytes[first_nz + 2] as u32)
    };
    // Avoid setting the sign bit (0x00800000).
    if compact & 0x0080_0000 != 0 {
        compact >>= 8;
        size += 1;
    }
    (size << 24) | (compact & 0x007f_ffff)
}

/// Check if a 256-bit block hash meets the compact `nBits` target (`hash <= target`).
pub fn hash_meets_target(hash: &Hash256, bits: u32) -> bool {
    let target = bits_to_target(bits);
    if target.is_zero() {
        return false;
    }
    U256::from_be_bytes(hash) <= target
}

/// Bitcoin Core's `GetBlockProof`: expected number of hashes required to find a block at `bits`.
/// Computed as `(~target / (target + 1)) + 1`, equivalent to `2^256 / (target + 1)`.
pub fn block_work(bits: u32) -> U256 {
    let target = bits_to_target(bits);
    if target.is_zero() {
        return U256::ZERO;
    }
    let denom = target.saturating_add(U256::ONE);
    if denom == U256::MAX {
        return U256::ONE;
    }
    let inv = U256([!target.0[0], !target.0[1], !target.0[2], !target.0[3]]);
    inv.div_u256(denom).saturating_add(U256::ONE)
}

/// Bitcoin Core's `CalculateNextWorkRequired`: adjusts `nBits` based on actual vs expected timespan,
/// clamped to `[expected / 4, expected * 4]` and capped at `pow_limit_bits`.
pub fn calculate_next_bits(
    last_bits: u32,
    actual_timespan_secs: u64,
    target_timespan_secs: u64,
    pow_limit_bits: u32,
) -> u32 {
    let denominator = target_timespan_secs.max(1);
    let elapsed = actual_timespan_secs.clamp((denominator / 4).max(1), denominator.saturating_mul(4));
    let (whole, rem) = bits_to_target(last_bits).div_rem_u64(denominator);
    let fraction = (u128::from(rem) * u128::from(elapsed)) / u128::from(denominator);
    let target = whole.mul_u64(elapsed).saturating_add(U256::from_u64(fraction as u64));
    target_to_bits(target.max(U256::ONE).min(bits_to_target(pow_limit_bits)))
}

// Historical v0.7.3 retarget rounding must remain reproducible before activation.
pub(crate) fn legacy_next_bits(last_bits: u32, actual_timespan_secs: u64,
    target_timespan_secs: u64, pow_limit_bits: u32) -> u32 {
    let min_span = (target_timespan_secs / 4).max(1);
    let max_span = target_timespan_secs.saturating_mul(4).max(1);
    let clamped = actual_timespan_secs.clamp(min_span, max_span);

    let old_target = bits_to_target(last_bits);
    let pow_limit = bits_to_target(pow_limit_bits);

    // Compute new_target = old_target * clamped / target_timespan_secs without overflowing.
    let new_target = if old_target > U256::MAX.div_u64(clamped.max(1)) {
        old_target.div_u64(target_timespan_secs.max(1)).mul_u64(clamped)
    } else {
        old_target.mul_u64(clamped).div_u64(target_timespan_secs.max(1))
    };

    let final_target = if new_target > pow_limit || new_target.is_zero() {
        pow_limit
    } else {
        new_target
    };
    target_to_bits(final_target)
}

/// Approximate human-readable mining difficulty relative to `pow_limit_bits`.
pub fn difficulty_ratio(bits: u32, pow_limit_bits: u32) -> f64 {
    let cur = bits_to_target(bits);
    let lim = bits_to_target(pow_limit_bits);
    if cur.is_zero() {
        return 0.0;
    }
    let to_f64 = |u: U256| -> f64 {
        (u.0[0] as f64) * 2f64.powi(192)
            + (u.0[1] as f64) * 2f64.powi(128)
            + (u.0[2] as f64) * 2f64.powi(64)
            + (u.0[3] as f64)
    };
    to_f64(lim) / to_f64(cur)
}

#[cfg(test)]
mod retarget_tests {
    use super::*;
    #[test]
    fn exact_identity_under_intermediate_overflow_and_lower_bound() {
        for bits in [0x20701234, 0x1f76abcd, 0x1d01ffff] {
            for span in [7, 37, 127, 6000, 7200, 86400] {
                assert_eq!(calculate_next_bits(bits, span, span, 0x207fffff), bits);
                let mut last = U256::ZERO;
                for elapsed in [0, 1, span / 4, span / 2, span, span * 2, span * 4, u64::MAX] {
                    let target = bits_to_target(calculate_next_bits(bits, elapsed, span, 0x207fffff));
                    assert!(target >= last && target <= bits_to_target(0x207fffff));
                    last = target;
                }
            }
        }
        assert_eq!(bits_to_target(calculate_next_bits(0x01010000, 1, 6000, 0x207fffff)), U256::ONE);
        assert_ne!(legacy_next_bits(0x20701234, 37, 37, 0x207fffff), 0x20701234);
    }
}
