//! Public inputs as the circuits see them: 32-byte big-endian words below the BN254 scalar
//! field order r.

use soroban_sdk::{xdr::ToXdr, Address, Env};

/// r, the BN254 scalar field order, big-endian.
pub const R_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d, 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9,
    0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// True iff `w < r`. The vault keys spent notes, seen commitments and roots by the raw word,
/// so a word at or above r (which a field hash would reduce to a smaller one) is refused.
pub fn is_canonical(w: &[u8; 32]) -> bool {
    for i in 0..32 {
        if w[i] != R_BE[i] {
            return w[i] < R_BE[i];
        }
    }
    false
}

/// A positive amount as a public input. i128 is below 2^127, so the word is canonical and
/// within the circuits' 2^128 range check.
pub fn amount_word(amount: i128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&(amount as u128).to_be_bytes());
    w
}

/// An address as a public input (the asset of a note, the recipient of a cash out).
///
/// On the EVM a 20-byte address is the field element itself. A Stellar address is 32 bytes
/// (an ed25519 key or a contract hash) plus its kind, more than a field element holds, so the
/// vault uses SHA-256 of the address's XDR (`ScVal::Address`) with the top three bits cleared:
/// a 253-bit value, below r. Finding a second address with the same value takes about 2^253
/// work, so a proof made for one recipient or asset cannot be used for another.
pub fn address_word(env: &Env, a: &Address) -> [u8; 32] {
    let mut w = env.crypto().sha256(&a.clone().to_xdr(env)).to_array();
    w[0] &= 0x1f;
    w
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_bounds() {
        assert!(is_canonical(&[0u8; 32]));
        let mut r_minus_1 = R_BE;
        r_minus_1[31] = 0;
        assert!(is_canonical(&r_minus_1));
        assert!(!is_canonical(&R_BE));
        assert!(!is_canonical(&[0xff; 32]));
        let mut top = [0u8; 32];
        top[0] = 0x1f;
        top[1..].fill(0xff);
        assert!(is_canonical(&top));
    }

    #[test]
    fn amounts() {
        let w = amount_word(i128::MAX);
        assert!(is_canonical(&w));
        assert_eq!(w[16], 0x7f);
        assert_eq!(amount_word(1)[31], 1);
    }
}
