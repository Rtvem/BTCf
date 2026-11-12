import test from 'node:test';
import assert from 'node:assert/strict';

import { Keypair } from './keys.ts';
import { keepSeed, parseStoredKey, pqKeysMatch, releaseAfter, saveOrDownload, withKeptFlag } from './pq.ts';
import { accountTxFee, actionFee, createSendGate, explainTxError, join, prepareForAccount, registerPqKey, resolvePreparedAccount, transfer } from './instructions.ts';

test('a different ML-DSA key is refused before sending', () => {
  const local = Uint8Array.from([1, 2, 3]);
  assert.equal(pqKeysMatch(local, '010203'), true);
  assert.equal(pqKeysMatch(local, '010204'), false);
  assert.equal(pqKeysMatch(local, null), true);
  assert.equal(pqKeysMatch(null, '010203'), false);
});

test('a mismatched ML-DSA key is not described as a missing signature', () => {
  const text = explainTxError('TransactionError: MissingPqSignature');
  assert.equal(text?.includes('absente'), true);
  assert.equal(text?.includes('différente'), true);
  assert.equal(explainTxError('anything else'), null);
});

test('a protected account pays for the ed25519 signature and the ML-DSA signature', () => {
  assert.equal(accountTxFee(5, false), 5);
  assert.equal(accountTxFee(5, true), 10);
  assert.equal(actionFee(5, 'transfer', false), 5);
  assert.equal(actionFee(5, 'transfer', true), 10);
  assert.equal(actionFee(5, 'stake', false), 10);
  assert.equal(actionFee(5, 'free', true), 0);
});

test('a stake registers the ML-DSA key only when the chain does not have one', async () => {
  const me = (await Keypair.generate()).publicKey;
  const other = (await Keypair.generate()).publicKey;
  const pq = new Uint8Array(1952).fill(4);
  const stake = [join(me)];

  const missing = prepareForAccount(stake, me, false, null);
  assert.equal(missing.needsNewKey, true);
  assert.equal(missing.needsPq, false);

  const first = prepareForAccount(stake, me, false, pq);
  assert.equal(first.needsNewKey, false);
  assert.equal(first.needsPq, true);
  assert.equal(first.instructions.length, 2);
  assert.deepEqual(first.instructions[0], registerPqKey(me, pq));
  assert.deepEqual(first.instructions[1], stake[0]);

  const again = prepareForAccount(stake, me, true, pq);
  assert.equal(again.needsPq, true);
  assert.equal(again.instructions.length, 1);

  const send = prepareForAccount([transfer(me, other, 1)], me, false, pq);
  assert.equal(send.needsPq, false);
  assert.equal(send.instructions.length, 1);

  const protectedSend = prepareForAccount([transfer(me, other, 1)], me, true, pq);
  assert.equal(protectedSend.needsPq, true);
  assert.equal(protectedSend.instructions.length, 1);
  assert.throws(() => prepareForAccount([transfer(me, other, 1)], me, true, null), /ML-DSA-65/);
});

test('an unprotected transfer does not load the ML-DSA key', async () => {
  const me = (await Keypair.generate()).publicKey;
  const other = (await Keypair.generate()).publicKey;
  let loads = 0;
  const result = await resolvePreparedAccount(
    [transfer(me, other, 1)],
    me,
    false,
    null,
    new Uint8Array(32).fill(9),
    async () => {
      loads += 1;
      throw new Error('wasm');
    },
    async () => {
      throw new Error('generate');
    },
  );
  assert.equal(loads, 0);
  assert.equal(result.prepared.needsPq, false);
  assert.equal(result.prepared.instructions.length, 1);
});

test('a stake reuses a stored ML-DSA seed instead of creating another', async () => {
  const me = (await Keypair.generate()).publicKey;
  const seed = new Uint8Array(32).fill(9);
  const loaded = new Uint8Array(1952).fill(4);
  let generated = 0;
  const result = await resolvePreparedAccount(
    [join(me)],
    me,
    false,
    null,
    seed,
    async (got) => {
      assert.deepEqual(got, seed);
      return loaded;
    },
    async () => {
      generated += 1;
      return new Uint8Array(1952);
    },
  );
  assert.equal(generated, 0);
  assert.equal(result.prepared.needsPq, true);
  assert.equal(result.prepared.instructions.length, 2);
  assert.deepEqual(result.key, loaded);
});

test('a new ML-DSA seed is downloaded when the browser cannot store it', () => {
  let downloads = 0;
  saveOrDownload(() => { throw new Error('private'); }, () => { downloads += 1; });
  assert.equal(downloads, 1);
  let saved = 0;
  saveOrDownload(() => { saved += 1; }, () => { throw new Error('unused'); });
  assert.equal(saved, 1);
  assert.throws(() => saveOrDownload(() => { throw new Error('private'); }, () => { throw new Error('blocked'); }));
});

test('saving the key marks the file as kept before it is written', () => {
  let published = '';
  const json = withKeptFlag(
    (kept) => JSON.stringify({ kept }),
    (text) => { published = text; },
  );
  assert.equal(published, json);
  assert.equal(JSON.parse(published).kept, true);
  let flag = true;
  assert.throws(() => withKeptFlag(
    (kept) => { flag = kept; return JSON.stringify({ kept }); },
    () => { throw new Error('blocked'); },
  ));
  assert.equal(flag, false);
});

test('the download link and its address stay until the browser takes the file', () => {
  const done = [];
  const queued = [];
  releaseAfter(() => done.push('link', 'address'), 'blob:key', (fn, ms) => queued.push({ fn, ms }));
  assert.equal(done.length, 0);
  assert.equal(queued.length, 1);
  assert.equal(queued[0].ms, 1500);
  queued[0].fn();
  assert.deepEqual(done, ['link', 'address']);
});

test('session storage is not enough to register a new ML-DSA seed', () => {
  let downloads = 0;
  let saves = 0;
  let savedAfterDownload = false;
  assert.equal(keepSeed(false, true, () => { saves += 1; savedAfterDownload = downloads === 1; }, () => { downloads += 1; }), true);
  assert.equal(saves, 1);
  assert.equal(downloads, 1);
  assert.equal(savedAfterDownload, true);
  downloads = 0;
  assert.equal(keepSeed(true, true, () => { throw new Error('private'); }, () => { downloads += 1; }), true);
  assert.equal(downloads, 0);
  saves = 0;
  assert.throws(() => keepSeed(false, true, () => { saves += 1; }, () => { throw new Error('blocked'); }));
  assert.equal(saves, 0);
  const solana = Array.from({ length: 64 }, (_, i) => i);
  const seed = Array.from({ length: 32 }, () => 7);
  assert.equal(parseStoredKey(JSON.stringify({ ed25519: solana, pq: seed })).kept, false);
  assert.equal(parseStoredKey(JSON.stringify({ ed25519: solana, pq: seed, kept: true })).kept, true);
});

test('a broken ML-DSA seed does not discard the ed25519 key', () => {
  const file = JSON.stringify({ ed25519: Array.from({ length: 64 }, (_, i) => i), pq: [1, 2, 3] });
  const parsed = parseStoredKey(file);
  assert.equal(parsed.pqRejected, true);
  assert.equal(parsed.pq, null);
  assert.deepEqual(parsed.solana, Array.from({ length: 64 }, (_, i) => i));

  const good = parseStoredKey(JSON.stringify({ ed25519: parsed.solana, pq: Array.from({ length: 32 }, () => 7) }));
  assert.equal(good.pqRejected, false);
  assert.equal(good.pq?.length, 32);
  assert.equal(good.pq?.[0], 7);

  const legacy = parseStoredKey(JSON.stringify(parsed.solana));
  assert.equal(legacy.pq, null);
  assert.equal(legacy.pqRejected, false);
  assert.throws(() => parseStoredKey('{'), /illisible/);
});

test('a second send is refused until the first one finishes', () => {
  const enter = createSendGate();
  const release = enter();
  assert.throws(() => enter(), /déjà en cours/);
  release();
  release();
  const again = enter();
  again();
  enter();
});
