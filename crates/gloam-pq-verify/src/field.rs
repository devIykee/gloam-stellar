//! BN254 scalar field arithmetic sized for a metered wasm interpreter.
//!
//! Soroban charges per executed wasm instruction, and wasm has no 64 x 64 -> 128 bit multiply.
//! So an element is nine 29-bit limbs: a limb product is one `i64.mul` under 2^58, and a whole
//! column of the 9 x 9 product plus the Montgomery reduction terms adds up in one `u64`. Limbs
//! are stored as `u32` and widened for arithmetic. `R = 2^261`.
//!
//! `Fr` holds a value in Montgomery form (`x R mod p`), `Raw` a value as is: field elements read
//! from a proof stay `Raw` (no conversion), and `Fr * Raw` is `Raw` (`xR * y / R = xy`). Both
//! keep the value in `[0, 2p)`: a multiplication maps inputs below `2^257` to an output below
//! `2p` with no final subtraction, and `add` and `sub` subtract `2p` at most once. `eq` and
//! `to_be` reduce fully.
//!
//! The kernels (`mont.rs`) are generated straight-line code, see tools/gen_mont.py. Sums of
//! products (`dot`, `eval`) add up unreduced columns and reduce once per 35 products.

use crate::mont::{self, Acc};

const B: u32 = 29;
const MASK: u32 = (1 << B) - 1;
pub const LIMBS: usize = 9;

/// Limbs of a field element, least significant first.
pub type Limbs = [u32; LIMBS];

/// p = 21888242871839275222246405745257275088548364400416034343698204186575808495617.
pub const P: Limbs = [268435457, 521120927, 240919632, 131109107, 361091715, 47923392, 10936641, 240920116, 3171406];
const TWO_P: Limbs = [2, 505370943, 481839265, 262218214, 185312518, 95846785, 21873282, 481840232, 6342812];
/// R mod p (Montgomery one) and R^2 mod p.
const R1: Limbs = [268435287, 514263732, 86771339, 391139145, 178784091, 490881230, 299191303, 86689704, 903222];
const R2: Limbs = [95853524, 102173274, 34397646, 498479371, 240439551, 486036963, 471195907, 131109217, 656714];
const ONE_RAW: Limbs = [1, 0, 0, 0, 0, 0, 0, 0, 0];
/// p as a 32-byte big-endian word.
pub const P_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// A field element in Montgomery form.
#[derive(Clone, Copy, Debug)]
#[repr(transparent)]
pub struct Fr(pub Limbs);

/// A field element as is (not in Montgomery form).
#[derive(Clone, Copy, Debug)]
#[repr(transparent)]
pub struct Raw(pub Limbs);

/// Operation counters for profiling (feature `count`, native builds only).
#[cfg(feature = "count")]
pub mod count {
    use core::sync::atomic::{AtomicUsize, Ordering};
    pub static MUL: AtomicUsize = AtomicUsize::new(0);
    pub static ADD: AtomicUsize = AtomicUsize::new(0);
    pub static MAC: AtomicUsize = AtomicUsize::new(0);
    pub fn mul() {
        MUL.fetch_add(1, Ordering::Relaxed);
    }
    pub fn add() {
        ADD.fetch_add(1, Ordering::Relaxed);
    }
    pub fn mac(n: usize) {
        MAC.fetch_add(n, Ordering::Relaxed);
    }
    /// (multiplications, additions, products inside sums of products) since the last call.
    pub fn take() -> (usize, usize, usize) {
        (MUL.swap(0, Ordering::Relaxed), ADD.swap(0, Ordering::Relaxed), MAC.swap(0, Ordering::Relaxed))
    }
}

#[inline(always)]
fn mmul(a: &Limbs, b: &Limbs) -> Limbs {
    #[cfg(feature = "count")]
    count::mul();
    mont::mul(a, b)
}

/// `x - 2p` if that is not negative, else `x` (input below 4p: output below 2p).
#[inline(always)]
fn sub_2p_if_ge(x: Limbs) -> Limbs {
    sub_if_ge(x, &TWO_P)
}

/// `x - p` if that is not negative, else `x` (input below 2p: the canonical value).
#[inline(always)]
fn sub_p_if_ge(x: Limbs) -> Limbs {
    sub_if_ge(x, &P)
}

#[inline(always)]
fn sub_if_ge(x: Limbs, m: &Limbs) -> Limbs {
    let mut s = [0u32; LIMBS];
    let mut borrow: i64 = 0;
    for i in 0..LIMBS {
        let t = (x[i] as i64).wrapping_sub(m[i] as i64).wrapping_add(borrow);
        s[i] = (t as u32) & MASK;
        borrow = t >> B;
    }
    if borrow < 0 {
        x
    } else {
        s
    }
}

/// Big-endian 32-byte word to nine 29-bit limbs (any 256-bit value fits).
#[inline(always)]
fn limbs_from_be(w: &[u8; 32]) -> Limbs {
    let q = |i: usize| -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&w[i..i + 8]);
        u64::from_be_bytes(b)
    };
    let (w3, w2, w1, w0) = (q(0), q(8), q(16), q(24)); // w0 least significant
    let m = MASK as u64;
    [
        (w0 & m) as u32,
        ((w0 >> 29) & m) as u32,
        (((w0 >> 58) | (w1 << 6)) & m) as u32,
        ((w1 >> 23) & m) as u32,
        (((w1 >> 52) | (w2 << 12)) & m) as u32,
        ((w2 >> 17) & m) as u32,
        (((w2 >> 46) | (w3 << 18)) & m) as u32,
        ((w3 >> 11) & m) as u32,
        (w3 >> 40) as u32,
    ]
}

/// Normalized limbs of a value below 2^256 to a big-endian word.
fn be_from_limbs(l: &Limbs) -> [u8; 32] {
    let g = |i: usize| l[i] as u64;
    let w0 = g(0) | (g(1) << 29) | (g(2) << 58);
    let w1 = (g(2) >> 6) | (g(3) << 23) | (g(4) << 52);
    let w2 = (g(4) >> 12) | (g(5) << 17) | (g(6) << 46);
    let w3 = (g(6) >> 18) | (g(7) << 11) | (g(8) << 40);
    let mut w = [0u8; 32];
    w[0..8].copy_from_slice(&w3.to_be_bytes());
    w[8..16].copy_from_slice(&w2.to_be_bytes());
    w[16..24].copy_from_slice(&w1.to_be_bytes());
    w[24..32].copy_from_slice(&w0.to_be_bytes());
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

/// `a + b` for inputs below 2p: output below 2p.
#[inline(always)]
fn add_limbs(a: &Limbs, b: &Limbs) -> Limbs {
    #[cfg(feature = "count")]
    count::add();
    let mut r = [0u32; LIMBS];
    let mut c = 0u32;
    for i in 0..LIMBS - 1 {
        let t = a[i].wrapping_add(b[i]).wrapping_add(c);
        r[i] = t & MASK;
        c = t >> B;
    }
    r[LIMBS - 1] = a[LIMBS - 1].wrapping_add(b[LIMBS - 1]).wrapping_add(c);
    sub_2p_if_ge(r)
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
        Some(Fr(mmul(&limbs_from_be(w), &R2)))
    }

    /// `uint256(w) mod p`, for any 256-bit word (`w R^2 / R < 2^256 p / 2^261 + p < 2p`).
    #[inline]
    pub fn reduce_be(w: &[u8; 32]) -> Fr {
        Fr(mmul(&limbs_from_be(w), &R2))
    }

    pub fn from_u64(x: u64) -> Fr {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&x.to_be_bytes());
        Fr::reduce_be(&w)
    }

    /// Canonical 32-byte big-endian encoding.
    pub fn to_be(&self) -> [u8; 32] {
        self.to_raw().to_be()
    }

    /// The same value as is.
    #[inline]
    pub fn to_raw(&self) -> Raw {
        Raw(mmul(&self.0, &ONE_RAW))
    }

    #[inline(always)]
    pub fn mul(&self, o: &Fr) -> Fr {
        Fr(mmul(&self.0, &o.0))
    }

    #[inline(always)]
    pub fn square(&self) -> Fr {
        Fr(mmul(&self.0, &self.0))
    }

    /// `self * b + c`.
    #[inline(always)]
    pub fn mul_add(&self, b: &Fr, c: &Fr) -> Fr {
        #[cfg(feature = "count")]
        count::mul();
        Fr(sub_2p_if_ge(mont::mul_add(&self.0, &b.0, &c.0)))
    }

    /// `self * y` for `y` as is: the product as is.
    #[inline(always)]
    pub fn mul_raw(&self, y: &Raw) -> Raw {
        Raw(mmul(&self.0, &y.0))
    }

    /// `self * y + c` with `y`, `c` and the result as is.
    #[inline(always)]
    pub fn mul_add_raw(&self, y: &Raw, c: &Raw) -> Raw {
        #[cfg(feature = "count")]
        count::mul();
        Raw(sub_2p_if_ge(mont::mul_add(&self.0, &y.0, &c.0)))
    }

    #[inline(always)]
    pub fn add(&self, o: &Fr) -> Fr {
        Fr(add_limbs(&self.0, &o.0))
    }

    /// `self - o + 2p`, then at most one `- 2p`.
    #[inline(always)]
    pub fn sub(&self, o: &Fr) -> Fr {
        #[cfg(feature = "count")]
        count::add();
        let mut r = [0u32; LIMBS];
        let mut c: i64 = 0;
        for i in 0..LIMBS - 1 {
            let t = (self.0[i] as i64).wrapping_add(TWO_P[i] as i64).wrapping_sub(o.0[i] as i64).wrapping_add(c);
            r[i] = (t as u32) & MASK;
            c = t >> B;
        }
        let top = (self.0[LIMBS - 1] as i64).wrapping_add(TWO_P[LIMBS - 1] as i64).wrapping_sub(o.0[LIMBS - 1] as i64).wrapping_add(c);
        r[LIMBS - 1] = top as u32;
        Fr(sub_2p_if_ge(r))
    }

    pub fn double(&self) -> Fr {
        self.add(self)
    }

    #[inline]
    pub fn eq(&self, o: &Fr) -> bool {
        sub_p_if_ge(self.0) == sub_p_if_ge(o.0)
    }

    pub fn is_zero(&self) -> bool {
        sub_p_if_ge(self.0) == [0; LIMBS]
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

    /// `sum c[i] x^i` (up to 1225 coefficients).
    pub fn eval(c: &[Fr], x: &Fr) -> Fr {
        Fr(eval_limbs(limbs_of(c), x))
    }
}

impl Raw {
    pub const ZERO: Raw = Raw([0; LIMBS]);

    /// Canonical decode with no conversion: `None` unless the word is `< p`.
    #[inline]
    pub fn from_be(w: &[u8; 32]) -> Option<Raw> {
        if !is_canonical(w) {
            return None;
        }
        Some(Raw(limbs_from_be(w)))
    }

    #[inline(always)]
    pub fn add(&self, o: &Raw) -> Raw {
        Raw(add_limbs(&self.0, &o.0))
    }

    #[inline]
    pub fn eq(&self, o: &Raw) -> bool {
        sub_p_if_ge(self.0) == sub_p_if_ge(o.0)
    }

    /// Canonical 32-byte big-endian encoding.
    pub fn to_be(&self) -> [u8; 32] {
        be_from_limbs(&sub_p_if_ge(self.0))
    }

    /// The same value in Montgomery form.
    #[inline]
    pub fn to_mont(&self) -> Fr {
        Fr(mmul(&self.0, &R2))
    }

    /// `sum c[i] x^i` for as-is `c`: the value as is (up to 1225 coefficients).
    pub fn eval(c: &[Raw], x: &Fr) -> Raw {
        Raw(eval_limbs(limbs_of(c), x))
    }
}

fn limbs_of<T>(v: &[T]) -> &[Limbs] {
    const { assert!(core::mem::size_of::<T>() == core::mem::size_of::<Limbs>()) };
    // Fr and Raw are #[repr(transparent)] over Limbs
    unsafe { core::slice::from_raw_parts(v.as_ptr() as *const Limbs, v.len()) }
}

/// `sum xs[i] ys[i] / R` for inputs below 2p: output below 2p.
#[inline(always)]
fn dot_limbs(xs: &[Limbs], ys: &[Limbs]) -> Limbs {
    #[cfg(feature = "count")]
    count::mac(xs.len().min(ys.len()));
    mont::dot(xs, ys)
}

/// `sum xs[i] ys[j]` over index pairs `(i, j)` for Montgomery `xs` and as-is `ys`: the sum as
/// is. Panics on an index out of range (callers check them first).
#[inline]
pub fn dot_idx(xs: &[Fr], ys: &[Raw], idx: &[(u32, u32)]) -> Raw {
    #[cfg(feature = "count")]
    count::mac(idx.len());
    Raw(mont::dot_idx(limbs_of(xs), limbs_of(ys), idx))
}

/// `sum xs[i] ys[i]` for Montgomery `xs` and `ys`: in Montgomery form.
#[inline]
pub fn dot(xs: &[Fr], ys: &[Fr]) -> Fr {
    Fr(dot_limbs(limbs_of(xs), limbs_of(ys)))
}

/// `sum xs[i] ys[i]` for Montgomery `xs` and as-is `ys`: the sum as is.
#[inline]
pub fn dot_raw(xs: &[Fr], ys: &[Raw]) -> Raw {
    Raw(dot_limbs(limbs_of(xs), limbs_of(ys)))
}

/// A running sum of products `sum x y / R` with lazy reduction (inputs below 2p).
pub struct Sum {
    acc: Acc,
    total: Limbs,
}

impl Sum {
    #[inline(always)]
    pub fn new() -> Sum {
        Sum { acc: Acc::new(), total: [0; LIMBS] }
    }
    #[inline(always)]
    fn mac(&mut self, x: &Limbs, y: &Limbs) {
        #[cfg(feature = "count")]
        count::mac(1);
        if self.acc.full() {
            self.total = add_limbs(&self.total, &self.acc.take());
        }
        self.acc.mac(x, y);
    }
    /// Add `x y` for Montgomery `x` and as-is `y`.
    #[inline(always)]
    pub fn add_raw(&mut self, x: &Fr, y: &Raw) {
        self.mac(&x.0, &y.0)
    }
    /// The sum of the `add_raw` products, as is.
    #[inline(always)]
    pub fn raw(mut self) -> Raw {
        Raw(add_limbs(&self.total, &self.acc.take()))
    }
}

/// `sum c[i] x^i` by baby steps and giant steps: `x^a` for `a <= A`, then
/// `sum_b (x^A)^b (sum_a c[A b + a] x^a)`. That is about `A + B` multiplications and `len + B`
/// products inside sums (one reduction per sum), against `len` multiplications for Horner.
#[inline(never)]
fn eval_limbs(c: &[Limbs], x: &Fr) -> Limbs {
    let len = c.len();
    if len == 0 {
        return [0; LIMBS];
    }
    let mut a = 1;
    while a * a < len {
        a += 1;
    }
    let b = (len + a - 1) / a;
    assert!(a <= 35 && b <= 35, "eval: too many coefficients");
    let mut xs = [Fr::ONE; 36];
    for i in 1..=a {
        xs[i] = xs[i - 1].mul(x);
    }
    let y = xs[a];
    let mut ys = [Fr::ONE; 35];
    let mut s = [[0u32; LIMBS]; 35];
    for bi in 0..b {
        if bi == 1 {
            ys[1] = y;
        } else if bi > 1 {
            ys[bi] = ys[bi - 1].mul(&y);
        }
        let lo = a * bi;
        let hi = (lo + a).min(len);
        s[bi] = dot_limbs(limbs_of(&xs[..hi - lo]), &c[lo..hi]);
    }
    dot_limbs(limbs_of(&ys[..b]), &s[..b])
}

/// `eq(r, i)` for all `i < 2^r.len()`, bit `b` of `i` against `r[b]`, into `out`.
pub fn eq_table_into(r: &[Fr], out: &mut [Fr]) {
    out[0] = Fr::ONE;
    let mut len = 1;
    for ri in r {
        for j in 0..len {
            let v = out[j];
            let hi = v.mul(ri);
            out[j + len] = hi;
            out[j] = v.sub(&hi);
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

/// Horner evaluation, index 0 = constant term. The running value stays in locals and below
/// 4p (no subtraction inside the loop).
#[inline(never)]
pub fn horner(coeffs: &[Fr], x: &Fr) -> Fr {
    #[cfg(feature = "count")]
    for _ in 0..coeffs.len() {
        count::mul();
    }
    let mut acc = [0u32; LIMBS];
    for c in coeffs.iter().rev() {
        acc = mont::mul_add_inl(&acc, &x.0, &c.0);
    }
    Fr(sub_2p_if_ge(acc))
}
