.PHONY: build test costs bench counts fees kernels testnet

# The contract tests load the built wasm (contractimport), so build first.
build:
	stellar contract build --package gloam-pq-verifier
	stellar contract build --package gloam-pq-bench

test: build
	cargo test --release -- --test-threads 1

# Per-circuit cost, staged flow and tamper tests against the wasm, with the numbers printed.
costs: build
	cargo test --release -p gloam-pq-verifier --test wasm -- --nocapture --test-threads 1

# Host functions versus wasm, and the cost of each verifier phase.
bench: build
	cargo test --release -p gloam-pq-bench -- --nocapture --test-threads 1

# Field operation counts per verification (native).
counts:
	cargo test --release -p gloam-pq-verify --features count --test count -- --nocapture

fees:
	python3 tools/fees.py limits/mainnet-settings.json

kernels:
	python3 tools/gen_mont.py > crates/gloam-pq-verify/src/mont.rs

# Deploy on testnet and verify the real proofs there (throwaway identity, testnet only).
testnet: build
	tools/testnet.sh
