//! A synthetic pre-existing two-leaf tree, with real compiled vault/verifier WASM.
//! This measures and tests settlement, not token deposits or network transactions.
extern crate std;
use self::std::{format, println};
use super::*;
use sha3::{Digest, Keccak256};
use soroban_sdk::testutils::{Address as _, MockAuth, MockAuthInvoke};
mod verifier {
    soroban_sdk::contractimport!(file = "../../target/wasm32v1-none/release/gloam_pq_verifier.wasm");
}
mod vault {
    soroban_sdk::contractimport!(file = "../../target/wasm32v1-none/release/gloam_vault.wasm");
}
fn fixture(name: &str) -> std::vec::Vec<u8> {
    std::fs::read(format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}
fn words(env: &Env, name: &str) -> std::vec::Vec<BytesN<32>> {
    fixture(name).chunks_exact(32).map(|w| BytesN::from_array(env, w.try_into().unwrap())).collect()
}
fn deploy(env: &Env, circuit: u32, name: &str) -> Address {
    let id = env.register(verifier::WASM, (circuit,));
    let c = verifier::Client::new(env, &id);
    for (i, part) in fixture(&format!("{name}.pqc")).chunks(60_000).enumerate() {
        c.load(&(i as u32), &Bytes::from_slice(env, part));
    }
    id
}
struct World {
    env: Env, id: Address, sender: Address, proof: std::vec::Vec<u8>,
    pubs: std::vec::Vec<BytesN<32>>, state: std::vec::Vec<BytesN<32>>,
}
impl World {
    fn new() -> Self {
        let env = Env::default();
        env.cost_estimate().disable_resource_limits();
        env.mock_all_auths();
        let verifiers = vault::Verifiers {
            shield: deploy(&env, 1, "shield"), transfer: deploy(&env, 2, "transfer"),
            unshield: deploy(&env, 3, "unshield"),
        };
        let combine = deploy(&env, 4, "transfer2");
        let owner = Address::generate(&env);
        let treasury = Address::generate(&env);
        let sender = Address::generate(&env);
        let id = env.register(vault::WASM, (owner, verifiers, 50u32, treasury, Vec::<vault::Limit>::new(&env), combine));
        let pubs = words(&env, "transfer2.pub");
        let state = words(&env, "state.pub");
        // Test-host fixture injection. No minting or production backdoor is added.
        env.as_contract(&id, || {
            insert(&env, &[&state[0], &state[1]]);
            for c in &state[..2] { set_flag(&env, &Key::Seen(c.clone())); }
        });
        assert_eq!(vault::Client::new(&env, &id).root(), pubs[0]);
        Self { env, id, sender, proof: fixture("transfer2.proof"), pubs, state }
    }
    fn client(&self) -> vault::Client<'_> { vault::Client::new(&self.env, &self.id) }
    fn staged(&self) -> (BytesN<32>, u32, Bytes) {
        let hash = BytesN::from_array(&self.env, &Keccak256::digest(&self.proof).into());
        let split = self.proof.len() - 120_000;
        let mut parts = 0;
        for chunk in self.proof[..split].chunks(64_000) {
            self.client().stage(&self.sender, &hash, &parts, &Bytes::from_slice(&self.env, chunk));
            parts += 1;
        }
        (hash, parts, Bytes::from_slice(&self.env, &self.proof[split..]))
    }
    fn send(&self, hash: &BytesN<32>, parts: u32, tail: &Bytes) -> Result<u32, u32> {
        match self.client().try_transfer2(&self.sender, hash, &parts, tail, &self.pubs[0], &self.pubs[1], &self.pubs[2], &self.pubs[3], &self.pubs[4], &Bytes::from_slice(&self.env, b"encrypted memo fixture")) {
            Ok(Ok(value)) => Ok(value),
            Err(Ok(error)) => Err(error.get_code()),
            other => panic!("Unexpected call result: {:?}", other),
        }
    }
    fn untouched(&self) {
        assert!(!self.client().is_spent(&self.pubs[1]));
        assert!(!self.client().is_spent(&self.pubs[2]));
        assert_eq!(self.client().root(), self.pubs[0]);
        assert_eq!(self.client().next_index(), 2);
    }
}
#[test]
fn combines_both_inputs_and_rejects_replay() {
    let w = World::new();
    let (hash, parts, tail) = w.staged();
    assert_eq!(w.send(&hash, parts, &tail), Ok(2));
    let r = w.env.cost_estimate().resources();
    println!("vault transfer2: {} instructions, {} memory bytes", r.instructions, r.mem_bytes);
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/../../vault-meter.json"), format!(
        "{{\"instructions\":{},\"memory_bytes\":{},\"cpu_limit\":400000000,\"cpu_fits\":{},\"fixture\":\"synthetic two-leaf starting tree; real compiled vault and verifier\"}}\n",
        r.instructions, r.mem_bytes, r.instructions < 400_000_000
    )).unwrap();
    assert!(w.client().is_spent(&w.pubs[1]));
    assert!(w.client().is_spent(&w.pubs[2]));
    assert_eq!(w.client().next_index(), 4);
    assert_eq!(w.client().root(), w.state[2]);
    let (hash, parts, tail) = w.staged();
    assert_eq!(w.send(&hash, parts, &tail), Err(Error::DuplicateCommitment as u32));
    assert_eq!(w.client().next_index(), 4);
}
#[test]
fn either_spent_input_refuses_the_entire_payment() {
    for input in [1, 2] {
        let w = World::new();
        w.env.as_contract(&w.id, || set_flag(&w.env, &Key::Spent(w.pubs[input].clone())));
        let (hash, parts, tail) = w.staged();
        assert_eq!(w.send(&hash, parts, &tail), Err(Error::AlreadySpent as u32));
        assert!(!w.client().is_spent(&w.pubs[3 - input]));
        assert_eq!(w.client().root(), w.pubs[0]);
        assert_eq!(w.client().next_index(), 2);
    }
}
#[test]
fn invalid_proof_and_unknown_root_leave_both_notes() {
    let mut w = World::new();
    w.proof[40] ^= 1;
    let (hash, parts, tail) = w.staged();
    assert_eq!(w.send(&hash, parts, &tail), Err(Error::InvalidProof as u32));
    w.untouched();
    let mut w = World::new();
    let root = w.pubs[0].clone();
    w.pubs[0] = BytesN::from_array(&w.env, &[0; 32]);
    let (hash, parts, tail) = w.staged();
    assert_eq!(w.send(&hash, parts, &tail), Err(Error::UnknownRoot as u32));
    w.pubs[0] = root;
    w.untouched();
}
#[test]
fn failure_after_spent_writes_rolls_back_notes_and_staged_proof() {
    let w = World::new();
    // Force insertion to fail after proof verification and both spent flags are written.
    let original = w.env.as_contract(&w.id, || {
        let old = load_tree(&w.env);
        let mut full = old.clone(); full.next = tree::CAPACITY - 1;
        save_tree(&w.env, &full);
        old
    });
    let (hash, parts, tail) = w.staged();
    assert_eq!(w.send(&hash, parts, &tail), Err(Error::TreeFull as u32));
    assert!(!w.client().is_spent(&w.pubs[1]));
    assert!(!w.client().is_spent(&w.pubs[2]));
    assert_eq!(w.client().root(), w.pubs[0]);
    w.env.as_contract(&w.id, || save_tree(&w.env, &original));
    // No re-staging: rollback must have restored the proof parts too.
    assert_eq!(w.send(&hash, parts, &tail), Ok(2));
}
#[test]
fn duplicate_input_and_staged_proof_hijack_are_refused() {
    let mut w = World::new();
    let (hash, parts, tail) = w.staged();
    let second = w.pubs[2].clone();
    w.pubs[2] = w.pubs[1].clone();
    assert_eq!(w.send(&hash, parts, &tail), Err(Error::DuplicateInput as u32));
    w.pubs[2] = second;
    w.untouched();
    let sender = w.sender.clone();
    w.sender = Address::generate(&w.env);
    assert_eq!(w.send(&hash, parts, &tail), Err(Error::PartMissing as u32));
    w.sender = sender;
    // Authorization includes BOTH nullifiers and the memo hash.
    let wrong_second = BytesN::from_array(&w.env, &[0; 32]);
    let memo_hash = BytesN::from_array(&w.env, &Keccak256::digest(b"encrypted memo fixture").into());
    let invoke = MockAuthInvoke {
        contract: &w.id, fn_name: "transfer2", sub_invokes: &[],
        args: (hash.clone(), parts, w.pubs[0].clone(), w.pubs[1].clone(), wrong_second,
            w.pubs[3].clone(), w.pubs[4].clone(), memo_hash).into_val(&w.env),
    };
    let signed = MockAuth { address: &w.sender, invoke: &invoke };
    assert!(w.client().mock_auths(&[signed]).try_transfer2(&w.sender, &hash, &parts, &tail,
        &w.pubs[0], &w.pubs[1], &w.pubs[2], &w.pubs[3], &w.pubs[4],
        &Bytes::from_slice(&w.env, b"encrypted memo fixture")).is_err());
    w.env.mock_all_auths();
    w.untouched();
    assert!(w.client().is_staged(&w.sender, &hash, &0));
}
