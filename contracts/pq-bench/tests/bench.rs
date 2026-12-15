//! Per-operation CPU and memory under Soroban's metered wasm interpreter (live cost model).
//! `cargo test -p gloam-pq-bench --release -- --nocapture` after `stellar contract build`.
use soroban_sdk::Env;

mod b {
    soroban_sdk::contractimport!(file = "../../target/wasm32v1-none/release/gloam_pq_bench.wasm");
}

fn cost(f: impl Fn(&b::Client, &Env)) -> (i64, i64) {
    let env = Env::default();
    env.cost_estimate().disable_resource_limits();
    let id = env.register(b::WASM, ());
    let c = b::Client::new(&env, &id);
    f(&c, &env);
    let r = env.cost_estimate().resources();
    (r.instructions, r.mem_bytes)
}

fn per_op(label: &str, n: u32, f: impl Fn(&b::Client, u32)) {
    let (c0, m0) = cost(|c, _| f(c, 0));
    let (c1, m1) = cost(|c, _| f(c, n));
    println!("{label:<44} cpu/op {:>9.0}   mem/op {:>7.0}", (c1 - c0) as f64 / n as f64, (m1 - m0) as f64 / n as f64);
}

#[test]
fn field_and_hash_costs() {
    per_op("field mul, wasm (9 x 29-bit limbs)", 2000, |c, n| {
        c.wasm_mul(&n);
    });
    per_op("field mul + add fused, wasm", 2000, |c, n| {
        c.wasm_mul_add(&n);
    });
    per_op("sum of 35 products (one reduction), wasm", 100, |c, n| {
        c.wasm_dot(&n);
    });
    per_op("decode a canonical word as is, wasm", 2000, |c, n| {
        c.wasm_decode(&n);
    });
    per_op("eval 597 coeffs, baby/giant steps, per point", 20, |c, n| {
        c.wasm_eval(&n, &597);
    });
    per_op("eval 342 coeffs, baby/giant steps, per point", 20, |c, n| {
        c.wasm_eval(&n, &342);
    });
    per_op("field add, wasm", 2000, |c, n| {
        c.wasm_add(&n);
    });
    per_op("field mul, host Bn254Fr via the SDK", 2000, |c, n| {
        c.host_mul_sdk(&n);
    });
    per_op("field mul, host bn254_fr_mul raw", 2000, |c, n| {
        c.host_mul_raw(&n);
    });
    per_op("field add, host Bn254Fr via the SDK", 2000, |c, n| {
        c.host_add_sdk(&n);
    });
    per_op("field add, host bn254_fr_add raw", 2000, |c, n| {
        c.host_add_raw(&n);
    });
    per_op("pow (14-bit exponent), wasm", 200, |c, n| {
        c.wasm_pow(&n, &16383);
    });
    per_op("pow (14-bit exponent), host via the SDK", 200, |c, n| {
        c.host_pow_sdk(&n, &16383);
    });
    per_op("Horner step (mul + add), wasm, 597 coeffs", 20, |c, n| {
        c.wasm_horner(&n, &597);
    });
    for len in [64u32, 224, 1184] {
        per_op(&format!("keccak {len} B, host"), 300, |c, n| {
            c.host_keccak(&n, &len);
        });
        per_op(&format!("keccak {len} B, wasm (tiny-keccak)"), 300, |c, n| {
            c.wasm_keccak(&n, &len);
        });
    }
}

#[test]
fn verifier_phases() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures");
    let names = ["outer sumcheck", "inner sumcheck", "matrix evaluation", "opening and query setup", "tables", "queries", "Merkle multiproof"];
    for (id, name) in [(1u32, "shield"), (2, "transfer"), (3, "unshield")] {
        let blob = std::fs::read(format!("{dir}/{name}.pqc")).unwrap();
        let proof = std::fs::read(format!("{dir}/{name}.proof")).unwrap();
        let pubs = std::fs::read(format!("{dir}/{name}.pub")).unwrap();
        let mut prev = cost(|c, env| {
            let mut v = soroban_sdk::Vec::new(env);
            for w in pubs.chunks(32) {
                v.push_back(soroban_sdk::BytesN::from_array(env, &w.try_into().unwrap()));
            }
            c.profile(&id, &soroban_sdk::Bytes::from_slice(env, &blob), &soroban_sdk::Bytes::from_slice(env, &proof), &v, &100);
        })
        .0;
        println!("{name}: call, copying blob and proof in {prev}");
        for stop in 1..=7u32 {
            let (cpu, _) = cost(|c, env| {
                let mut v = soroban_sdk::Vec::new(env);
                for w in pubs.chunks(32) {
                    v.push_back(soroban_sdk::BytesN::from_array(env, &w.try_into().unwrap()));
                }
                let ok = c.profile(&id, &soroban_sdk::Bytes::from_slice(env, &blob), &soroban_sdk::Bytes::from_slice(env, &proof), &v, &(stop % 7));
                assert!(ok);
            });
            println!("  {:<28} {:>11}", names[stop as usize - 1], cpu - prev);
            prev = cpu;
        }
        println!("  total {prev}");
    }
}

#[test]
fn poseidon_costs() {
    // chained from zero: the first two outputs are the tree's zeros[1] and zeros[2]
    let env = Env::default();
    env.cost_estimate().disable_resource_limits();
    let id = env.register(b::WASM, ());
    let c = b::Client::new(&env, &id);
    let z1 = soroban_sdk::U256::from_be_bytes(&env, &soroban_sdk::Bytes::from_slice(&env, &hex32("2098f5fb9e239eab3ceac3f27b81e481dc3124d55ffed523a839ee8446b64864")));
    assert_eq!(c.poseidon_host(&1), z1);
    assert_eq!(c.poseidon_wasm(&1).to_array(), hex32("2098f5fb9e239eab3ceac3f27b81e481dc3124d55ffed523a839ee8446b64864"));
    per_op("Poseidon(a, b), host permutation", 40, |c, n| {
        c.poseidon_host(&n);
    });
    per_op("Poseidon parameters as host objects (once per call)", 5, |c, n| {
        c.poseidon_setup(&n);
    });
    per_op("Poseidon(a, b), wasm", 10, |c, n| {
        c.poseidon_wasm(&n);
    });
}

fn hex32(h: &str) -> [u8; 32] {
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
    }
    o
}
