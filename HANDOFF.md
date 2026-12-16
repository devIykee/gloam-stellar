# Stellar continuation checkpoint

16 December 2026. Default local branch: `vault`; push destination: `origin pq-verifier`.

The ordinary vault/client checkpoint is commit `664d3a2`.

The ordinary single-input vault/client continuation is complete and exercised
with XLM and canonical Circle testnet USDC. See README and `testnet/vault/` for
confirmed transactions and balance assertions. Owner-transfer entry points were
removed to match the immutable-owner design. Owner, code and verifiers cannot be
replaced. This remains a testnet prototype with no external review.

New validation:

- `make test`: 41 Rust tests pass; one fixture-writing helper intentionally ignored.
- In `tools/client`, `npm test`: six tests pass, including encrypted memo binding
  and malformed decrypted notes. `npm run typecheck` passes.
- The two-input experiment: 19 witness cases, compiled verifier checks and five
  compiled vault tests pass. The complete XLM combining run also passed on testnet.

The experiment lives in `experiments/two-input`, not the default contract build.
Its Python runners copy and patch source into ignored `build/`. They never edit
the supplied monorepo or default contract source. Use the documented commands in
that directory's README. The network CLI is an explicit separate command that
uses fresh Friendbot accounts and discards its keys and temporary witness files.

The two-input settlement used 390,727,226 of 400,000,000 instructions on testnet.
Only 2.3% headroom remains. Optimize and test larger/worst-case tree insertion and
resource footprints before considering a production interface. Keep the regular
single-input path. USDC combining, general app/SDK integration, archival recovery
and external review remain outstanding. Never represent the working experiment
as a production rollout or a patch to existing immutable EVM vaults.

The phone's current-vault workaround is a separate job: split a payment across
several independent notes, preserve part metadata, and persist/reconcile the run
across app restarts. Merely looping the current send function is insufficient.
