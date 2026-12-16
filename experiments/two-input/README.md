# Two-input payment experiment

This evaluates a new statement: spend two notes of the same asset into a payment
and change. It does not modify existing deployments or the default vault build.
A separate prototype completed a real Stellar testnet run on 16 December 2026.
It has had no external review and is not a production feature.

## Result

Two deposits of 4 XLM and 3 XLM became one 6 XLM payment and 1 XLM change, in one
atomic settlement after two proof-staging transactions. Both input nullifiers
were spent, the recipient opened its encrypted memo, the event tree matched the
contract, and replay simulation refused the completed transfer. Both outputs
were then cashed out, the 0.5% fees collected, and the vault checked empty.

The final settlement was **124,568 bytes and 390,727,226 declared instructions**,
below the live testnet limits of 132,096 bytes and 400,000,000 instructions. The
CPU headroom is only **2.3%**. This successful case is not a claim that every tree
insertion position, proof shape, memo size or storage footprint fits. Resource
optimization and wider budget coverage are required before production use.

- [Successful testnet manifest](testnet/2026-12-16T01-20-52-078Z/manifest.json)
- [Every transaction, size, resource declaration and fee](testnet/2026-12-16T01-20-52-078Z/summary.json)
- [Local measurements, circuit digest, compiler versions and live limit snapshot](result.json)

Local compiled-WASM measurements were 340,003,755 instructions for staged
verification, and 362,918,365 for the vault transition, using about 5.1 MB of
memory. The test host is not a substitute for live simulation, as the higher
network declaration demonstrates.

19 witness cases passed. Compiled verifier tests checked two randomized proofs,
staging, every public input's binding, tampering and noncanonical inputs. Five
compiled vault tests covered the successful transition, replay, either input
already spent, invalid proof, unknown root, duplicate input, staged-proof
hijacking and authorization of the second nullifier. A forced insertion failure
after both spent flags were written rolled back both flags, output records and
staged-proof consumption; retry then succeeded without re-staging.

Public inputs are `[root, nullifier0, nullifier1, payment, change]`. Both input
notes must have a valid depth-20 membership path under that root. Their nullifiers
must differ. Input amounts and the payment must be positive; change may be zero.
Every amount fits 127 bits, and the two input amounts must equal payment plus
change. Secrets must be nonzero, and the output commitments must differ.

The experiment uses a separate circuit id, 4, and pins its generated blob in an
isolated copy of the Soroban verifier. It doubles the witness and constraint
capacity to 16,384, keeps 256-column commitment rows, 85 queries and 20 grinding
bits, and reports the existing prover's soundness calculation. That calculation
is not an independent cryptographic review.

## Reproduce

Requires Circom, Rust, Stellar CLI, Python 3 and Node 24, plus the existing
Stellar client dependencies (`npm ci` in `tools/client`). The Gloam monorepo
supplies the prover source; a node_modules directory supplies circomlib.

```sh
python3 run.py /path/to/gloam /path/to/node_modules
python3 vault.py
# From the repository root, explicit network execution with fresh Friendbot keys:
node tools/client/src/experiment-two-input.ts testnet
```

The runner copies source into ignored `build/`, compiles the circuit, exercises
valid and invalid witnesses, checks that the blob encodes the R1CS exactly,
creates two real randomized proofs, verifies them with the native prover, then
measures the compiled verifier WASM under Soroban's metered test host. It checks
binding of all five public inputs and rejects tampered proofs and noncanonical
public inputs. Generated results are in `build/result.json`.

The nested component grouping change only affects the row/column layout. Use
`--raw-layout` as the third argument to measure the upstream layout unchanged.
The exact blob-versus-R1CS check is mandatory for either layout.

`vault.py` copies the default vault into the ignored experiment workspace, adds
the separately pinned verifier and `transfer2` entry point, and keeps the existing
one-input path. Its host tests explicitly seed a synthetic starting tree; the
network CLI instead makes real token deposits. Neither script edits the default
contract source. The CLI scans the new `Combined` event and encrypted memos,
checks the resulting roots and balances, and removes its temporary witness files.

Experimental verifier and vault retention target 1,000,000 ledgers, with a
500,000-ledger refresh threshold. An initial deployment attempt with the original
3,000,000-ledger verifier target exceeded the SDK transaction fee field's uint32
maximum; its failed manifest is retained. No notes had been deposited in that
attempt. Shorter retention changes rent and maintenance needs, not proof checks.

The host benchmark disables resource enforcement so an oversized experiment can
still be measured. `staged_cpu_fits` is a comparison with the recorded 400M CPU
limit, not a successful network transaction. Transaction envelopes, the vault's
own checks/tree writes, storage limits and live network simulation must also fit.

## Remaining product work

A production version needs resource headroom, a stable reviewed circuit/verifier
and vault interface, general client/SDK support for two-input planning and the
new event, recovery/indexing support, and external review. The regular app and
phone have not been wired to this prototype. Existing immutable deployments gain
nothing from these experimental files.

Tests establish the listed behavior for the examined cases, not a security proof
or production readiness. The live combining run used XLM. The separate ordinary
vault run in the root README also tested USDC, but USDC combining has not yet been
run on the network.
