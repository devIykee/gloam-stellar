//! BN254 scalar field arithmetic sized for a metered wasm interpreter.
//!
//! Soroban charges per executed wasm instruction, and wasm has no 64 x 64 -> 128 bit multiply.
//! So an element is nine 29-bit limbs held in `u64`s: a limb product is one `i64.mul` and fits
//! 58 bits, and a whole column of the 9 x 9 product plus the Montgomery reduction terms (at
//! most 18 products, under 2^62.2) adds up in one `u64` with no carry handling until the
//! column ends. `R = 2^261`.
//!
//! Elements are kept in Montgomery form with value in `[0, 2p)`: `mul` maps inputs below `2p`
//! to an output below `2p` without a final subtraction (`4p^2 / R + p < 2p` since `4p < R`),
//! and `add` and `sub` subtract `2p` at most once. `eq` and `to_bytes` reduce fully.

/// Limb width and count.
const B: u32 = 29;
const MASK: u64 = (1 << B) - 1;
pub const LIMBS: usize = 9;

/// p = 21888242871839275222246405745257275088548364400416034343698204186575808495617.
pub const P: [u64; LIMBS] = [
    268435457, 521120927, 240919632, 131109107, 361091715, 47923392, 10936641, 240920116, 3171406,
];
const TWO_P: [u64; LIMBS] = [
    2, 505370943, 481839265, 262218214, 185312518, 95846785, 21873282, 481840232, 6342812,
];
/// -p^-1 mod 2^29 (p = 1 + 2^28 * odd, so this is 2^28 - 1).
const NP: u64 = 268435455;
/// R mod p (Montgomery one) and R^2 mod p.
const R1: [u64; LIMBS] = [
    268435287, 514263732, 86771339, 391139145, 178784091, 490881230, 299191303, 86689704, 903222,
];
const R2: [u64; LIMBS] = [
    95853524, 102173274, 34397646, 498479371, 240439551, 486036963, 471195907, 131109217, 656714,
];
/// p as a 32-byte big-endian word.
pub const P_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

#[derive(Clone, Copy, Debug)]
pub struct Fr(pub [u64; LIMBS]);

#[inline(always)]
fn mont_mul(a: &[u64; LIMBS], b: &[u64; LIMBS]) -> [u64; LIMBS] {
    // Product scanning with the reduction folded into the same columns.
    let mut m = [0u64; LIMBS];
    let mut r = [0u64; LIMBS];
    let mut carry: u64 = 0;
    let mut k = 0;
    while k < LIMBS {
        let mut t = carry;
        let mut i = 0;
        while i <= k {
            t += a[i] * b[k - i];
            i += 1;
        }
        let mut j = 0;
        while j < k {
            t += m[j] * P[k - j];
            j += 1;
        }
        let mk = t.wrapping_mul(NP) & MASK;
        t += mk * P[0];
        m[k] = mk;
        carry = t >> B;
        k += 1;
    }
    while k < 2 * LIMBS - 1 {
        let mut t = carry;
        let mut i = k + 1 - LIMBS;
        while i < LIMBS {
            t += a[i] * b[k - i] + m[i] * P[k - i];
            i += 1;
        }
        r[k - LIMBS] = t & MASK;
        carry = t >> B;
        k += 1;
    }
    r[LIMBS - 1] = carry;
    r
}

/// `x - 2p` if that is not negative, else `x`.
#[inline(always)]
fn sub_2p_if_ge(x: [u64; LIMBS]) -> [u64; LIMBS] {
    let mut s = [0u64; LIMBS];
    let mut borrow: i64 = 0;
    for i in 0..LIMBS {
        let t = x[i] as i64 - TWO_P[i] as i64 + borrow;
        s[i] = (t as u64) & MASK;
        borrow = t >> B;
    }
    if borrow < 0 {
        x
    } else {
        s
    }
}

/// `x - p` if that is not negative, else `x` (input below 2p gives the canonical value).
#[inline(always)]
fn sub_p_if_ge(x: [u64; LIMBS]) -> [u64; LIMBS] {
    let mut s = [0u64; LIMBS];
    let mut borrow: i64 = 0;
    for i in 0..LIMBS {
        let t = x[i] as i64 - P[i] as i64 + borrow;
        s[i] = (t as u64) & MASK;
        borrow = t >> B;
    }
    if borrow < 0 {
        x
    } else {
        s
    }
}

/// 32-byte big-endian word to 29-bit limbs (any 256-bit value fits nine limbs).
#[inline(always)]
fn limbs_from_be(w: &[u8; 32]) -> [u64; LIMBS] {
    let mut l = [0u64; LIMBS];
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut li = 0;
    let mut i = 32;
    while i > 0 {
        i -= 1;
        acc |= (w[i] as u64) << bits;
        bits += 8;
        if bits >= B {
            l[li] = acc & MASK;
            li += 1;
            acc >>= B;
            bits -= B;
        }
    }
    l[li] = acc;
    l
}

fn be_from_limbs(l: &[u64; LIMBS]) -> [u8; 32] {
    let mut w = [0u8; 32];
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut li = 0;
    let mut i = 32;
    while i > 0 {
        while bits < 8 && li < LIMBS {
            acc |= l[li] << bits;
            bits += B;
            li += 1;
        }
        i -= 1;
        w[i] = acc as u8;
        acc >>= 8;
        bits = bits.saturating_sub(8);
    }
    w
}

/// Big-endian compare `w < p`.
#[inline(always)]
pub fn is_canonical(w: &[u8; 32]) -> bool {
    for i in 0..32 {
        if w[i] != P_BE[i] {
            return w[i] < P_BE[i];
        }
    }
    false
}

impl Fr {
    pub const ZERO: Fr = Fr([0; LIMBS]);
    pub const ONE: Fr = Fr(R1);

    /// Canonical decode: `None` unless the word is `< p`.
    #[inline]
    pub fn from_be(w: &[u8; 32]) -> Option<Fr> {
        if !is_canonical(w) {
            return None;
        }
        Some(Fr(mont_mul(&limbs_from_be(w), &R2)))
    }

    /// `uint256(w) mod p`. Valid for any 256-bit word: `w * R2 < p * R`.
    #[inline]
    pub fn reduce_be(w: &[u8; 32]) -> Fr {
        Fr(mont_mul(&limbs_from_be(w), &R2))
    }

    pub fn from_u64(x: u64) -> Fr {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&x.to_be_bytes());
        Fr::reduce_be(&w)
    }

    /// Canonical 32-byte big-endian encoding.
    pub fn to_be(&self) -> [u8; 32] {
        let mut one = [0u64; LIMBS];
        one[0] = 1;
        be_from_limbs(&sub_p_if_ge(mont_mul(&self.0, &one)))
    }

    #[inline(always)]
    pub fn mul(&self, o: &Fr) -> Fr {
        Fr(mont_mul(&self.0, &o.0))
    }

    #[inline(always)]
    pub fn square(&self) -> Fr {
        Fr(mont_mul(&self.0, &self.0))
    }

    #[inline(always)]
    pub fn add(&self, o: &Fr) -> Fr {
        let mut r = [0u64; LIMBS];
        let mut c = 0u64;
        for i in 0..LIMBS {
            let t = self.0[i] + o.0[i] + c;
            r[i] = t & MASK;
            c = t >> B;
        }
        Fr(sub_2p_if_ge(r))
    }

    /// `self - o + 2p`, then at most one `- 2p`.
    #[inline(always)]
    pub fn sub(&self, o: &Fr) -> Fr {
        let mut r = [0u64; LIMBS];
        let mut c: i64 = 0;
        for i in 0..LIMBS {
            let t = self.0[i] as i64 + TWO_P[i] as i64 - o.0[i] as i64 + c;
            r[i] = (t as u64) & MASK;
            c = t >> B;
        }
        Fr(sub_2p_if_ge(r))
    }

    #[inline(always)]
    pub fn double(&self) -> Fr {
        self.add(self)
    }

    pub fn canonical(&self) -> [u64; LIMBS] {
        sub_p_if_ge(self.0)
    }

    #[inline]
    pub fn eq(&self, o: &Fr) -> bool {
        self.canonical() == o.canonical()
    }

    pub fn is_zero(&self) -> bool {
        self.canonical() == [0; LIMBS]
    }

    pub fn pow(&self, mut e: u64) -> Fr {
        let mut base = *self;
        let mut acc = Fr::ONE;
        while e > 0 {
            if e & 1 == 1 {
                acc = acc.mul(&base);
            }
            e >>= 1;
            if e > 0 {
                base = base.square();
            }
        }
        acc
    }
}

/// `eq(r, i)` for all `i < 2^r.len()`, little-endian index order, written into `out`
/// (length `2^r.len()`).
pub fn eq_table_into(r: &[Fr], out: &mut [Fr]) {
    out[0] = Fr::ONE;
    let mut len = 1;
    for ri in r {
        let one_minus = Fr::ONE.sub(ri);
        for j in 0..len {
            let v = out[j];
            out[j + len] = v.mul(ri);
            out[j] = v.mul(&one_minus);
        }
        len *= 2;
    }
}

/// `eq(a, b) = prod (a_i b_i + (1 - a_i)(1 - b_i))`.
pub fn eq_eval(a: &[Fr], b: &[Fr]) -> Fr {
    let mut acc = Fr::ONE;
    for (x, y) in a.iter().zip(b) {
        // x y + (1 - x)(1 - y) = 2 x y - x - y + 1
        let xy = x.mul(y);
        let t = xy.double().sub(x).sub(y).add(&Fr::ONE);
        acc = acc.mul(&t);
    }
    acc
}

/// Horner evaluation, index 0 = constant term.
#[inline]
pub fn horner(coeffs: &[Fr], x: &Fr) -> Fr {
    let mut acc = Fr::ZERO;
    for c in coeffs.iter().rev() {
        acc = acc.mul(x).add(c);
    }
    acc
}
