//! Gloam post-quantum proof verifier on Soroban (prototype).
//!
//! One contract instance per circuit (shield, transfer or unshield), like the EVM vaults'
//! PQShieldVerifier, PQTransferVerifier and PQUnshieldVerifier. The constructor takes the
//! circuit blob, refuses it unless its Keccak equals the digest compiled in for that circuit,
//! and keeps it in persistent entries of at most `BLOB_PART` bytes (a ledger entry holds at
//! most 64 KiB). Nothing can change the blob afterwards: there is no owner and no setter.
//!
//! A shield proof (about 60 KB) fits one transaction and goes to `verify`. A transfer or
//! unshield proof (about 150 KB) does not fit the 129 KiB transaction limit, so the sender
//! writes its first part with `stage` in one transaction and sends the rest to
//! `verify_staged` in the next. Staged parts are keyed by (sender, Keccak of the whole proof,
//! index): only the sender can write or use them (`require_auth`), and `verify_staged`
//! refuses unless the joined proof hashes to the key, so a part cannot be swapped and nobody
//! can finish someone else's staged proof.
#![no_std]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec as AVec;
use gloam_pq_verify::{Circuit, Hasher};
use soroban_sdk::{contract, contracterror, contractimpl, contracttype, panic_with_error, Address, Bytes, BytesN, Env, Vec};

/// Bytes per stored blob part (under the 64 KiB ledger entry limit with room for the key).
pub const BLOB_PART: u32 = 60_000;
/// Largest proof accepted (the biggest real proofs are about 153 KB).
pub const MAX_PROOF: u32 = 200_000;
/// Largest staged part (one ledger entry).
pub const MAX_PART: u32 = 64_000;
/// How long staged parts live (temporary storage, in ledgers; about one day at 5 s).
pub const STAGE_TTL: u32 = 17_280;
/// TTL targets for the blob and the instance (persistent; about 180 days).
const KEEP_TTL: u32 = 3_000_000;
const KEEP_THRESHOLD: u32 = 2_073_600;

#[contracttype]
#[derive(Clone)]
pub enum Key {
    Circuit,
    Blob(u32),
    Stage(Address, BytesN<32>, u32),
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    UnknownCircuit = 1,
    WrongBlob = 2,
    PartTooLarge = 3,
    TooManyParts = 4,
}

struct HostKeccak<'a>(&'a Env);

impl Hasher for HostKeccak<'_> {
    fn keccak(&self, parts: &[&[u8]]) -> [u8; 32] {
        let total: usize = parts.iter().map(|p| p.len()).sum();
        let mut stack = [0u8; 1280];
        let mut heap;
        let buf: &mut [u8] = if total <= stack.len() {
            &mut stack[..total]
        } else {
            heap = vec![0u8; total];
            &mut heap[..]
        };
        let mut o = 0;
        for p in parts {
            buf[o..o + p.len()].copy_from_slice(p);
            o += p.len();
        }
        let b = Bytes::from_slice(self.0, buf);
        self.0.crypto().keccak256(&b).to_array()
    }
}

fn circuit(env: &Env) -> Circuit {
    let id: u32 = env.storage().instance().get(&Key::Circuit).unwrap();
    Circuit::from_id(id).unwrap()
}

fn parts_of(c: Circuit) -> u32 {
    (c.blob_len() as u32 + BLOB_PART - 1) / BLOB_PART
}

/// The verdict for a proof already in host memory.
fn check(env: &Env, proof: &Bytes, public_inputs: &Vec<BytesN<32>>) -> bool {
    let c = circuit(env);
    if proof.len() > MAX_PROOF || public_inputs.len() as usize != c.params().n_pub {
        return false;
    }
    // the blob, from its persistent parts, into linear memory
    let mut blob = vec![0u8; c.blob_len()];
    let mut off = 0usize;
    for i in 0..parts_of(c) {
        let part: Bytes = env.storage().persistent().get(&Key::Blob(i)).unwrap();
        let n = part.len() as usize;
        part.copy_into_slice(&mut blob[off..off + n]);
        off += n;
    }
    let mut pb = vec![0u8; proof.len() as usize];
    proof.copy_into_slice(&mut pb);
    let pubs: AVec<[u8; 32]> = public_inputs.iter().map(|w| w.to_array()).collect();
    gloam_pq_verify::verify(&HostKeccak(env), c, &blob, &pb, &pubs).is_ok()
}

#[contract]
pub struct PqVerifier;

#[contractimpl]
impl PqVerifier {
    /// `circuit`: 1 shield, 2 transfer, 3 unshield. `blob`: that circuit's blob, whose Keccak
    /// must be the pinned digest.
    pub fn __constructor(env: Env, circuit: u32, blob: Bytes) {
        let c = Circuit::from_id(circuit).unwrap_or_else(|| panic_with_error!(&env, Error::UnknownCircuit));
        if blob.len() as usize != c.blob_len() || env.crypto().keccak256(&blob).to_array() != c.digest() {
            panic_with_error!(&env, Error::WrongBlob);
        }
        let store = env.storage().persistent();
        for i in 0..parts_of(c) {
            let end = ((i + 1) * BLOB_PART).min(blob.len());
            let key = Key::Blob(i);
            store.set(&key, &blob.slice(i * BLOB_PART..end));
            store.extend_ttl(&key, KEEP_THRESHOLD, KEEP_TTL);
        }
        env.storage().instance().set(&Key::Circuit, &circuit);
        env.storage().instance().extend_ttl(KEEP_THRESHOLD, KEEP_TTL);
    }

    /// Which circuit this instance checks (1 shield, 2 transfer, 3 unshield).
    pub fn circuit(env: Env) -> u32 {
        circuit(&env).id() as u32
    }

    /// True iff `proof` is a valid gloam-pq v1 proof of this circuit for `public_inputs`
    /// (each a 32-byte big-endian word below the BN254 scalar field order).
    pub fn verify(env: Env, proof: Bytes, public_inputs: Vec<BytesN<32>>) -> bool {
        check(&env, &proof, &public_inputs)
    }

    /// Write part `index` of the proof whose Keccak is `proof_hash`, for `sender` only.
    pub fn stage(env: Env, sender: Address, proof_hash: BytesN<32>, index: u32, part: Bytes) {
        sender.require_auth();
        if part.len() > MAX_PART {
            panic_with_error!(&env, Error::PartTooLarge);
        }
        if index >= 4 {
            panic_with_error!(&env, Error::TooManyParts);
        }
        let key = Key::Stage(sender, proof_hash, index);
        let tmp = env.storage().temporary();
        tmp.set(&key, &part);
        tmp.extend_ttl(&key, STAGE_TTL, STAGE_TTL);
    }

    /// Join `sender`'s staged parts `0..parts` for `proof_hash` with `tail`, and verify the
    /// result if (and only if) it hashes to `proof_hash`. The staged parts are removed either
    /// way once they were all present.
    pub fn verify_staged(env: Env, sender: Address, proof_hash: BytesN<32>, parts: u32, tail: Bytes, public_inputs: Vec<BytesN<32>>) -> bool {
        sender.require_auth();
        if parts > 4 {
            return false;
        }
        let tmp = env.storage().temporary();
        let mut proof = Bytes::new(&env);
        for i in 0..parts {
            let key = Key::Stage(sender.clone(), proof_hash.clone(), i);
            match tmp.get::<Key, Bytes>(&key) {
                Some(b) => proof.append(&b),
                None => return false,
            }
        }
        proof.append(&tail);
        for i in 0..parts {
            tmp.remove(&Key::Stage(sender.clone(), proof_hash.clone(), i));
        }
        if env.crypto().keccak256(&proof).to_array() != proof_hash.to_array() {
            return false;
        }
        check(&env, &proof, &public_inputs)
    }

    /// Extend the TTL of the instance, the code and the blob (anyone can pay for it).
    pub fn keep(env: Env) {
        env.storage().instance().extend_ttl(KEEP_THRESHOLD, KEEP_TTL);
        let c = circuit(&env);
        for i in 0..parts_of(c) {
            env.storage().persistent().extend_ttl(&Key::Blob(i), KEEP_THRESHOLD, KEEP_TTL);
        }
    }
}
