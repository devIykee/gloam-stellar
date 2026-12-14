//! The field against arkworks' BN254 scalar field on random and edge values.
use ark_ff::{BigInteger, Field, PrimeField, UniformRand};
use gloam_pq_verify::field::{is_canonical, Fr, P_BE};
use rand_chacha::rand_core::SeedableRng;

type A = ark_bn254::Fr;

fn to_be(a: &A) -> [u8; 32] {
    let b = a.into_bigint().to_bytes_be();
    let mut w = [0u8; 32];
    w[32 - b.len()..].copy_from_slice(&b);
    w
}

fn mine(a: &A) -> Fr {
    Fr::from_be(&to_be(a)).unwrap()
}

#[test]
fn ops_match_arkworks() {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([3; 32]);
    let mut vals: Vec<A> = (0..400).map(|_| A::rand(&mut rng)).collect();
    vals.extend([A::from(0u64), A::from(1u64), -A::from(1u64), -A::from(2u64), A::from(2u64).inverse().unwrap()]);
    for w in vals.windows(2) {
        let (a, b) = (w[0], w[1]);
        let (x, y) = (mine(&a), mine(&b));
        assert_eq!(x.mul(&y).to_be(), to_be(&(a * b)));
        assert_eq!(x.add(&y).to_be(), to_be(&(a + b)));
        assert_eq!(x.sub(&y).to_be(), to_be(&(a - b)));
        assert_eq!(x.square().to_be(), to_be(&a.square()));
        assert_eq!(x.pow(12345).to_be(), to_be(&a.pow([12345u64])));
        assert!(x.mul(&y).eq(&mine(&(a * b))));
        // long chains stay in range: repeated mul/add/sub without canonicalizing
        let mut acc = x;
        let mut aa = a;
        for _ in 0..50 {
            acc = acc.mul(&y).add(&x).sub(&y).add(&acc);
            aa = aa * b + a - b + aa;
        }
        assert_eq!(acc.to_be(), to_be(&aa));
    }
}

#[test]
fn reduce_and_canonical() {
    let mut w = P_BE;
    assert!(!is_canonical(&w));
    assert!(Fr::from_be(&w).is_none());
    w[31] -= 1; // p - 1
    assert!(is_canonical(&w));
    assert_eq!(Fr::from_be(&w).unwrap().to_be(), w);
    assert!(Fr::from_be(&[0xff; 32]).is_none());
    // uint256 mod p for the largest word
    let r = Fr::reduce_be(&[0xff; 32]);
    let want = A::from_be_bytes_mod_order(&[0xff; 32]);
    assert_eq!(r.to_be(), to_be(&want));
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([9; 32]);
    for _ in 0..200 {
        let mut b = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rng, &mut b);
        assert_eq!(Fr::reduce_be(&b).to_be(), to_be(&A::from_be_bytes_mod_order(&b)));
    }
}
