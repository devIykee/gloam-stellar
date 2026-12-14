//! Verifier for gloam-pq v1, Gloam's post-quantum proofs (Spartan with masked sumchecks over a
//! hiding Reed-Solomon commitment, Keccak-256 transcript and Merkle trees, BN254 scalar field).
//! The protocol is specified in packages/pq-prover/DESIGN.md of the Gloam monorepo; this crate
//! reads the same proof bytes and circuit blobs as the Rust, wasm and Solidity verifiers there.
//!
//! `no_std` with `alloc`, no dependencies: Keccak comes from the caller (`Hasher`), so a
//! Soroban contract can use the host's `keccak256` and a native test can use the `sha3` crate.
#![no_std]

extern crate alloc;

pub mod field;
pub mod verify;

pub use verify::{verify, Circuit, Params, Reject};

/// Keccak-256 of the concatenation of `parts`.
pub trait Hasher {
    fn keccak(&self, parts: &[&[u8]]) -> [u8; 32];
}
