//! Field operation and hash counts per verification (`cargo test --features count -- --nocapture`).
#![cfg(feature = "count")]
use gloam_pq_verify::{field::count, verify, Circuit, Hasher};
use sha3::{Digest, Keccak256};
use std::cell::Cell;

struct K(Cell<(usize, usize)>);
impl Hasher for K {
    fn keccak(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut h = Keccak256::new();
        let mut n = 0;
        for p in parts {
            h.update(p);
            n += p.len();
        }
        let (c, b) = self.0.get();
        self.0.set((c + 1, b + n));
        h.finalize().into()
    }
}

#[test]
fn op_counts() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures");
    for (c, name) in [(Circuit::Shield, "shield"), (Circuit::Transfer, "transfer"), (Circuit::Unshield, "unshield")] {
        let blob = std::fs::read(format!("{dir}/{name}.pqc")).unwrap();
        let proof = std::fs::read(format!("{dir}/{name}.proof")).unwrap();
        let pubs: Vec<[u8; 32]> = std::fs::read(format!("{dir}/{name}.pub")).unwrap().chunks(32).map(|x| x.try_into().unwrap()).collect();
        let k = K(Cell::new((0, 0)));
        count::take();
        verify(&k, c, &blob, &proof, &pubs).unwrap();
        let (m, a, s) = count::take();
        let (hc, hb) = k.0.get();
        println!("{name}: {m} field mul, {s} products in lazy sums, {a} add/sub, {hc} keccak calls over {hb} bytes");
    }
}
