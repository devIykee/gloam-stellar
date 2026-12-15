// node --test src/*.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { poseidon2, poseidon3 } from "./poseidon.ts";
import { NoteTree, zeros } from "./tree.ts";
import { addressInput, FIELD_ORDER } from "./field.ts";
import { makeNote } from "./note.ts";

test("Poseidon matches the circuits", () => {
  // the tree's first empty-subtree hash, and the commitment in packages/pq-prover/fixtures/shield-input.json
  assert.equal(poseidon2(0n, 0n), 14744269619966411208579211824598458697587494354926760081771325075741142829156n);
  assert.equal(poseidon3(12345678901234567890n, 10n ** 15n, 0n), 11179136681126804365240602711725845052065738228952456689860115672198330107473n);
  // the EVM vaults' empty root (IncrementalMerkleTreePoseidon)
  assert.equal(zeros()[20], 15019797232609675441998260052101280400536945603062888308240081994073687793470n);
});

test("tree paths open to the root", () => {
  const t = new NoteTree();
  assert.equal(t.root(), zeros()[20]);
  const leaves = [5n, 6n, 7n, 8n, 9n];
  leaves.forEach((l) => t.insert(l));
  for (let i = 0; i < leaves.length; i++) {
    const { pathElements, pathIndices } = t.path(i);
    let h = leaves[i]!;
    for (let j = 0; j < 20; j++) h = pathIndices[j] ? poseidon2(pathElements[j]!, h) : poseidon2(h, pathElements[j]!);
    assert.equal(h, t.root());
  }
});

test("address inputs are below the field order and differ by address", () => {
  const a = addressInput("CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC");
  const b = addressInput("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN7");
  assert.ok(a < 1n << 253n && a < FIELD_ORDER);
  assert.notEqual(a, b);
  const n = makeNote(5n, "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC", 7n);
  assert.equal(n.commitment, poseidon3(7n, 5n, a));
  assert.equal(n.nullifier, poseidon2(7n, n.commitment));
});

test("address inputs match the vault's (contracts/gloam-vault/tests/vault.rs)", () => {
  const hex = (a: string) => addressInput(a).toString(16).padStart(64, "0");
  assert.equal(hex("CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"), "0e4aa435104e99396374229550d3a03621b79c54a608bfad280f002411ce53f2");
  assert.equal(hex("GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"), "18622f1b6bed4428f007d87a0699c11bd471da6079d3bd54389565e67ca04c85");
});
