import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { hexEncode } from './encoding.ts';
import { Keypair, verify } from './keys.ts';
import { PqKeypair, shareAttempt, verifyPq } from './pq.ts';
import { ix } from './index.ts';
import { MAX_TX_SIZE, signTransaction } from './transaction.ts';

test('a failed wasm load can be tried again', async () => {
  let calls = 0;
  const load = shareAttempt(async () => {
    calls += 1;
    if (calls === 1) throw new Error('missing');
    return 'ready';
  });
  await assert.rejects(load(), /missing/);
  assert.equal(await load(), 'ready');
  assert.equal(await load(), 'ready');
  assert.equal(calls, 2);
});

test('an ML-DSA key signs and rejects a different message', async () => {
  const key = await PqKeypair.fromSeed(new Uint8Array(32).fill(7));
  const again = await PqKeypair.fromSeed(new Uint8Array(32).fill(7));
  assert.deepEqual(again.publicKey, key.publicKey);
  const msg = new TextEncoder().encode('btcf');
  const sig = await key.signDeterministic(msg);
  assert.equal(sig.length, 3309);
  assert.deepEqual(await key.signDeterministic(msg), sig);
  assert.equal(await verifyPq(key.publicKey, msg, sig), true);
  assert.equal(await verifyPq(key.publicKey, new TextEncoder().encode('btcF'), sig), false);
  const hedged = await key.sign(msg);
  assert.equal(hedged.length, 3309);
  assert.equal(await verifyPq(key.publicKey, msg, hedged), true);
});

test('the deterministic signature matches the Rust runtime', async () => {
  const vector = JSON.parse(readFileSync(new URL('../fixtures/pq-vector.json', import.meta.url), 'utf8')) as {
    publicKey: string;
    signature: string;
  };
  const key = await PqKeypair.fromSeed(new Uint8Array(32).fill(7));
  const sig = await key.signDeterministic(new TextEncoder().encode('btcf'));
  assert.equal(hexEncode(key.publicKey), vector.publicKey);
  assert.equal(hexEncode(sig), vector.signature);
});

test('a hybrid transaction carries the ML-DSA signature and still fits', async () => {
  const ed = await Keypair.fromSeed(new Uint8Array(32).fill(9));
  const pq = await PqKeypair.fromSeed(new Uint8Array(32).fill(4));
  const to = (await Keypair.fromSeed(new Uint8Array(32).fill(3))).publicKey;
  const blockhash = (await Keypair.fromSeed(new Uint8Array(32).fill(8))).publicKey.toBase58();
  const tx = await signTransaction(
    [ix.transfer(ed.publicKey, to, 1000)],
    [ed],
    blockhash,
    [{ owner: ed.publicKey, sign: (m) => pq.signDeterministic(m) }],
  );
  assert.ok(tx.wire.length > 3309, `wire ${tx.wire.length} has no room for an ML-DSA signature`);
  assert.ok(tx.wire.length <= MAX_TX_SIZE, `wire ${tx.wire.length} exceeds ${MAX_TX_SIZE}`);
  assert.equal(await verify(ed.publicKey, tx.signature, tx.message.bytes), true);
  const empty = await signTransaction([ix.transfer(ed.publicKey, to, 1000), ix.pqAuthPlaceholder(ed.publicKey)], [ed], blockhash);
  assert.equal(await verifyPq(pq.publicKey, empty.message.bytes, pqSignature(tx.message.bytes)), true);
});

/** Compact-u16 length of a 3309-byte ML-DSA signature, then the signature itself. */
function pqSignature(message: Uint8Array): Uint8Array {
  for (let i = 0; i + 2 + 3309 <= message.length; i += 1) {
    if (message[i] === 0xed && message[i + 1] === 0x19) return message.subarray(i + 2, i + 2 + 3309);
  }
  throw new Error('no ML-DSA signature in the signed message');
}
