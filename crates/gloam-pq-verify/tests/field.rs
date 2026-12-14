//! The field against arkworks' BN254 scalar field on random and edge values.
use ark_ff::{BigInteger, Field, PrimeField, UniformRand};
use gloam_pq_verify::field::{dot, dot_raw, eq_eval, eq_table_into, horner, is_canonical, Fr, Raw, Sum, P_BE};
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

#[test]
fn raw_mul_add_and_dot_match_arkworks() {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([5; 32]);
    let xs: Vec<A> = (0..300).map(|_| A::rand(&mut rng)).collect();
    let mut ys: Vec<A> = (0..300).map(|_| A::rand(&mut rng)).collect();
    // worst case for the accumulator bounds: values next to p
    ys[0] = -A::from(1u64);
    ys[1] = -A::from(2u64);
    for i in 0..299 {
        let (a, b, c) = (xs[i], ys[i], xs[i + 1]);
        assert_eq!(mine(&a).mul_add(&mine(&b), &mine(&c)).to_be(), to_be(&(a * b + c)));
        let rb = Raw::from_be(&to_be(&b)).unwrap();
        let rc = Raw::from_be(&to_be(&c)).unwrap();
        let got = mine(&a).mul_raw(&rb);
        assert!(got.eq(&Raw::from_be(&to_be(&(a * b))).unwrap()));
        assert!(mine(&a).mul_add_raw(&rb, &rc).eq(&Raw::from_be(&to_be(&(a * b + c))).unwrap()));
        assert_eq!(rb.to_mont().to_be(), to_be(&b));
    }
    for len in [0usize, 1, 6, 7, 8, 34, 35, 36, 70, 71, 300] {
        let want: A = xs[..len].iter().zip(&ys[..len]).map(|(a, b)| *a * b).sum();
        let mx: Vec<Fr> = xs[..len].iter().map(mine).collect();
        let my: Vec<Fr> = ys[..len].iter().map(mine).collect();
        let ry: Vec<Raw> = ys[..len].iter().map(|b| Raw::from_be(&to_be(b)).unwrap()).collect();
        assert_eq!(dot(&mx, &my).to_be(), to_be(&want), "dot len {len}");
        assert!(dot_raw(&mx, &ry).eq(&Raw::from_be(&to_be(&want)).unwrap()), "dot_raw len {len}");
    }
    // values just below 2p (non-canonical but in range) through the accumulator
    let near = Fr::from_be(&to_be(&-A::from(1u64))).unwrap();
    let twice = near.add(&near); // 2(p-1) mod p, stored below 2p
    let v: Vec<Fr> = vec![twice; 70];
    let want = (-A::from(2u64)) * (-A::from(2u64)) * A::from(70u64);
    assert_eq!(dot(&v, &v).to_be(), to_be(&want));
}

#[test]
fn eval_horner_and_tables_match_arkworks() {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([7; 32]);
    let x = A::rand(&mut rng);
    for len in [0usize, 1, 2, 3, 4, 35, 36, 94, 342, 597, 1225] {
        let c: Vec<A> = (0..len).map(|_| A::rand(&mut rng)).collect();
        let want: A = c.iter().rev().fold(A::from(0u64), |acc, ci| acc * x + ci);
        let cm: Vec<Fr> = c.iter().map(mine).collect();
        let cr: Vec<Raw> = c.iter().map(|v| Raw::from_be(&to_be(v)).unwrap()).collect();
        assert_eq!(Fr::eval(&cm, &mine(&x)).to_be(), to_be(&want), "eval len {len}");
        assert_eq!(Raw::eval(&cr, &mine(&x)).to_be(), to_be(&want), "raw eval len {len}");
        assert_eq!(horner(&cm, &mine(&x)).to_be(), to_be(&want), "horner len {len}");
    }
    // Horner with coefficients next to p
    let c: Vec<A> = (0..200).map(|i| -A::from(i as u64 + 1)).collect();
    let want: A = c.iter().rev().fold(A::from(0u64), |acc, ci| acc * x + ci);
    let cm: Vec<Fr> = c.iter().map(mine).collect();
    assert_eq!(horner(&cm, &mine(&x)).to_be(), to_be(&want));
    assert_eq!(Fr::eval(&cm, &mine(&x)).to_be(), to_be(&want));
    // eq tables
    let r: Vec<A> = (0..5).map(|_| A::rand(&mut rng)).collect();
    let rm: Vec<Fr> = r.iter().map(mine).collect();
    let mut out = vec![Fr::ZERO; 32];
    eq_table_into(&rm, &mut out);
    for (i, o) in out.iter().enumerate() {
        let want: A = r.iter().enumerate().map(|(b, rb)| if (i >> b) & 1 == 1 { *rb } else { A::from(1u64) - rb }).product();
        assert_eq!(o.to_be(), to_be(&want));
    }
    let s: Vec<A> = (0..5).map(|_| A::rand(&mut rng)).collect();
    let sm: Vec<Fr> = s.iter().map(mine).collect();
    let want: A = r.iter().zip(&s).map(|(a, b)| *a * b + (A::from(1u64) - a) * (A::from(1u64) - b)).product();
    assert_eq!(eq_eval(&rm, &sm).to_be(), to_be(&want));
    // running sums past the reduction limit
    let mut sum = Sum::new();
    let mut want = A::from(0u64);
    for i in 0..200u64 {
        let a = A::rand(&mut rng);
        let b = if i % 3 == 0 { -A::from(1u64) } else { A::rand(&mut rng) };
        sum.add_raw(&mine(&a), &Raw::from_be(&to_be(&b)).unwrap());
        want += a * b;
    }
    assert_eq!(sum.raw().to_be(), to_be(&want));
    // conversions
    let v = A::rand(&mut rng);
    assert_eq!(mine(&v).to_raw().to_be(), to_be(&v));
    assert_eq!(Raw::from_be(&to_be(&v)).unwrap().to_mont().to_be(), to_be(&v));
}
