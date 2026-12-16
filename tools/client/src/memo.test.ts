import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateReceiveKey, sealToReceiveTag } from '@gloamtrade/sdk';
import { FIELD_ORDER } from './field.ts';
import { makeNote } from './note.ts';
import { openPayment, sealPayment } from './memo.ts';

const asset = 'CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC';
const vault = 'CBFWLC2ADVW5YCTUOTCKGE5PWE2UJNTNTQHZW6M7KP7MN37JLGKBBEMZ';

test('encrypted payment binds the recipient, vault and commitment', async () => {
  const key = await generateReceiveKey({ postQuantum: true });
  const other = await generateReceiveKey({ postQuantum: true });
  const note = makeNote(60n, asset);
  const memo = await sealPayment(note, vault, key.tag);
  assert.deepEqual(await openPayment(memo, note.commitment, vault, key), note);
  assert.equal(await openPayment(memo, note.commitment, vault, other), null);
  assert.equal(await openPayment(memo, note.commitment + 1n, vault, key), null);
  assert.equal(await openPayment(memo, note.commitment, asset, key), null);
});

test('malformed or noncanonical decrypted notes are ignored', async () => {
  const key = await generateReceiveKey({ postQuantum: true });
  const note = makeNote(60n, asset, 101n);
  const valid = { v: 1, chain: 'stellar', vault, asset, amount: '60', secret: '101' };
  for (const value of [null, [], 'bad', { ...valid, amount: 60 }, { ...valid, amount: '-1' }, { ...valid, secret: '-1' }, { ...valid, secret: FIELD_ORDER.toString() }, { ...valid, asset: 'bad' }]) {
    const memo = new TextEncoder().encode(await sealToReceiveTag(JSON.stringify(value), key.tag));
    assert.equal(await openPayment(memo, note.commitment, vault, key), null);
  }
  assert.equal(await openPayment(new Uint8Array([1, 2]), note.commitment, vault, key), null);
});
