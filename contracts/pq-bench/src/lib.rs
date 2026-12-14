//! Microbenchmarks for choosing between Soroban host functions and plain wasm for the
//! verifier's hot paths. Each entry point repeats one operation `n` times; the test subtracts
//! the `n = 0` run and divides. Not part of the verifier.
#![no_std]

extern crate alloc;

use gloam_pq_verify::field::{horner, Fr, Raw};
use soroban_sdk::crypto::bn254::Bn254Fr;
use soroban_sdk::{contract, contractimpl, Bytes, BytesN, Env, Val, Vec as SVec};

// The raw host function behind Bn254Fr multiplication (module "c", export "u" in env.json):
// two U256Val in, one U256Val out, without the SDK's re-check that the result is below r.
#[cfg(target_family = "wasm")]
#[link(wasm_import_module = "c")]
extern "C" {
    #[link_name = "u"]
    fn raw_bn254_fr_mul(a: u64, b: u64) -> u64;
    #[link_name = "s"]
    fn raw_bn254_fr_add(a: u64, b: u64) -> u64;
}

// Native builds (the test harness runs the wasm file, not these) never call them.
#[cfg(not(target_family = "wasm"))]
unsafe fn raw_bn254_fr_mul(_: u64, _: u64) -> u64 {
    unreachable!()
}
#[cfg(not(target_family = "wasm"))]
unsafe fn raw_bn254_fr_add(_: u64, _: u64) -> u64 {
    unreachable!()
}

const X: [u8; 32] = [
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
];
const Y: [u8; 32] = [
    0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65, 0x43, 0x21, 0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65, 0x43, 0x21,
    0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65, 0x43, 0x21, 0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65, 0x43, 0x21,
];

struct HostKeccak<'a>(&'a Env);

impl gloam_pq_verify::Hasher for HostKeccak<'_> {
    fn keccak(&self, parts: &[&[u8]]) -> [u8; 32] {
        let total: usize = parts.iter().map(|p| p.len()).sum();
        let mut buf = alloc::vec![0u8; total];
        let mut o = 0;
        for p in parts {
            buf[o..o + p.len()].copy_from_slice(p);
            o += p.len();
        }
        self.0.crypto().keccak256(&Bytes::from_slice(self.0, &buf)).to_array()
    }
}

#[contract]
pub struct Bench;

#[contractimpl]
impl Bench {
    pub fn wasm_mul(_env: Env, n: u32) -> BytesN<32> {
        let mut x = Fr::from_be(&X).unwrap();
        let y = Fr::from_be(&Y).unwrap();
        for _ in 0..n {
            x = x.mul(&y);
        }
        BytesN::from_array(&_env, &x.to_be())
    }

    /// `n` terms of an unreduced sum of products (one reduction at the end per 35 terms).
    pub fn wasm_dot(_env: Env, n: u32) -> BytesN<32> {
        let y = Fr::from_be(&Y).unwrap();
        let x = Fr::from_be(&X).unwrap();
        let xs = [x; 35];
        let ys = [y; 35];
        let mut r = Fr::ZERO;
        for _ in 0..n {
            r = r.add(&gloam_pq_verify::field::dot(&xs, &ys));
        }
        BytesN::from_array(&_env, &r.to_be())
    }

    pub fn wasm_mul_add(_env: Env, n: u32) -> BytesN<32> {
        let mut x = Fr::from_be(&X).unwrap();
        let y = Fr::from_be(&Y).unwrap();
        for _ in 0..n {
            x = x.mul_add(&y, &y);
        }
        BytesN::from_array(&_env, &x.to_be())
    }

    pub fn wasm_add(_env: Env, n: u32) -> BytesN<32> {
        let mut x = Fr::from_be(&X).unwrap();
        let y = Fr::from_be(&Y).unwrap();
        for _ in 0..n {
            x = x.add(&y);
        }
        BytesN::from_array(&_env, &x.to_be())
    }

    /// Baby-step giant-step evaluation of a `len`-coefficient polynomial at `n` points.
    pub fn wasm_eval(env: Env, n: u32, len: u32) -> BytesN<32> {
        let y = Fr::from_be(&Y).unwrap();
        let mut c = alloc::vec::Vec::with_capacity(len as usize);
        let mut v = Fr::from_be(&X).unwrap();
        for _ in 0..len {
            c.push(v.to_raw());
            v = v.add(&y);
        }
        let mut acc = Raw::ZERO;
        let mut pt = y;
        for _ in 0..n {
            acc = acc.add(&Raw::eval(&c, &pt));
            pt = pt.add(&Fr::ONE);
        }
        BytesN::from_array(&env, &acc.to_be())
    }

    /// The verifier up to stop point `stop` (0: all of it), for the cost of each phase.
    pub fn profile(env: Env, circuit: u32, blob: Bytes, proof: Bytes, pubs: SVec<BytesN<32>>, stop: u32) -> bool {
        let c = gloam_pq_verify::Circuit::from_id(circuit).unwrap();
        let mut b = alloc::vec![0u8; blob.len() as usize];
        blob.copy_into_slice(&mut b);
        let mut p = alloc::vec![0u8; proof.len() as usize];
        proof.copy_into_slice(&mut p);
        let pubs: alloc::vec::Vec<[u8; 32]> = pubs.iter().map(|w| w.to_array()).collect();
        gloam_pq_verify::profile::set(stop as u8);
        gloam_pq_verify::verify(&HostKeccak(&env), c, &b, &p, &pubs).is_ok()
    }

    /// Decode `n` canonical words as is.
    pub fn wasm_decode(env: Env, n: u32) -> BytesN<32> {
        let mut acc = Raw::ZERO;
        let mut w = X;
        for i in 0..n {
            w[31] = i as u8;
            acc = acc.add(&Raw::from_be(core::hint::black_box(&w)).unwrap());
        }
        BytesN::from_array(&env, &acc.to_be())
    }

    /// Horner of a `len`-coefficient polynomial at `n` points (the per-query hot loop).
    pub fn wasm_horner(env: Env, n: u32, len: u32) -> BytesN<32> {
        let y = Fr::from_be(&Y).unwrap();
        let mut c = alloc::vec::Vec::with_capacity(len as usize);
        let mut v = Fr::from_be(&X).unwrap();
        for _ in 0..len {
            c.push(v);
            v = v.add(&y);
        }
        let mut acc = Fr::ZERO;
        let mut pt = y;
        for _ in 0..n {
            acc = acc.add(&horner(&c, &pt));
            pt = pt.add(&Fr::ONE);
        }
        BytesN::from_array(&env, &acc.to_be())
    }

    pub fn host_mul_sdk(env: Env, n: u32) -> BytesN<32> {
        let mut x = Bn254Fr::from_bytes(BytesN::from_array(&env, &X));
        let y = Bn254Fr::from_bytes(BytesN::from_array(&env, &Y));
        for _ in 0..n {
            x = x * y.clone();
        }
        x.to_bytes()
    }

    pub fn host_add_sdk(env: Env, n: u32) -> BytesN<32> {
        let mut x = Bn254Fr::from_bytes(BytesN::from_array(&env, &X));
        let y = Bn254Fr::from_bytes(BytesN::from_array(&env, &Y));
        for _ in 0..n {
            x = x + y.clone();
        }
        x.to_bytes()
    }

    pub fn host_mul_raw(env: Env, n: u32) -> BytesN<32> {
        let x0 = Bn254Fr::from_bytes(BytesN::from_array(&env, &X));
        let y = Bn254Fr::from_bytes(BytesN::from_array(&env, &Y));
        let yp = y.as_val().get_payload();
        let mut xp = x0.as_val().get_payload();
        for _ in 0..n {
            xp = unsafe { raw_bn254_fr_mul(xp, yp) };
        }
        let _ = Val::from_payload(xp);
        x0.to_bytes()
    }

    pub fn host_add_raw(env: Env, n: u32) -> BytesN<32> {
        let x0 = Bn254Fr::from_bytes(BytesN::from_array(&env, &X));
        let y = Bn254Fr::from_bytes(BytesN::from_array(&env, &Y));
        let yp = y.as_val().get_payload();
        let mut xp = x0.as_val().get_payload();
        for _ in 0..n {
            xp = unsafe { raw_bn254_fr_add(xp, yp) };
        }
        let _ = Val::from_payload(xp);
        x0.to_bytes()
    }

    pub fn wasm_pow(env: Env, n: u32, e: u64) -> BytesN<32> {
        let mut x = Fr::from_be(&X).unwrap();
        for _ in 0..n {
            x = x.pow(e);
        }
        BytesN::from_array(&env, &x.to_be())
    }

    pub fn host_pow_sdk(env: Env, n: u32, e: u64) -> BytesN<32> {
        let mut x = Bn254Fr::from_bytes(BytesN::from_array(&env, &X));
        for _ in 0..n {
            x = x.pow(e);
        }
        x.to_bytes()
    }

    /// `n` Keccak-256 of `len` bytes from linear memory, on the host (copy in, hash, copy out).
    pub fn host_keccak(env: Env, n: u32, len: u32) -> BytesN<32> {
        let mut buf = alloc::vec![7u8; len as usize];
        for _ in 0..n {
            let h = env.crypto().keccak256(&Bytes::from_slice(&env, &buf)).to_array();
            let k = 32.min(buf.len());
            buf[..k].copy_from_slice(&h[..k]);
        }
        let mut out = [0u8; 32];
        let k = 32.min(buf.len());
        out[..k].copy_from_slice(&buf[..k]);
        BytesN::from_array(&env, &out)
    }

    /// The same inside wasm (tiny-keccak).
    pub fn wasm_keccak(env: Env, n: u32, len: u32) -> BytesN<32> {
        use tiny_keccak::Hasher;
        let mut buf = alloc::vec![7u8; len as usize];
        for _ in 0..n {
            let mut k = tiny_keccak::Keccak::v256();
            k.update(&buf);
            let mut h = [0u8; 32];
            k.finalize(&mut h);
            let k = 32.min(buf.len());
            buf[..k].copy_from_slice(&h[..k]);
        }
        let mut out = [0u8; 32];
        let k = 32.min(buf.len());
        out[..k].copy_from_slice(&buf[..k]);
        BytesN::from_array(&env, &out)
    }
}
