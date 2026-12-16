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
- The two-input experiment: 19 witness cases, compiled verifier checks and ten
  compiled vault tests pass. The complete XLM combining run also passed on testnet.

The experiment lives in `experiments/two-input`, not the default contract build.
Its Python runners copy and patch source into ignored `build/`. They never edit
the supplied monorepo or default contract source. Use the documented commands in
that directory's README. The network CLI is an explicit separate command that
uses fresh Friendbot accounts and discards its keys and temporary witness files.

The latest two-input path splits verification from atomic settlement using a
caller-bound, statement-bound one-day receipt. A real canonical testnet USDC run
completed: `experiments/two-input/testnet/2026-12-16T01-37-13-162Z/`.
Prepare used 366,988,160 declared instructions (8.3% headroom); settlement used
24,391,475. Both nullifiers are spent together, and receipt consumption rolls
back on failure. Ten compiled vault tests pass, including max-memo carry-boundary
metering through index 524,287, expired/mismatched receipt, intervening spend,
wrong auth, bad proof, staged-proof hijacking and forced rollback. Default
contracts and existing deployments are unchanged. Keep the ordinary one-input
path. General app/SDK integration, archival recovery, wider live budget coverage
and external review remain outstanding.

The phone's current-vault workaround is a separate job: split a payment across
several independent notes, preserve part metadata, and persist/reconcile the run
across app restarts. Merely looping the current send function is insufficient.
