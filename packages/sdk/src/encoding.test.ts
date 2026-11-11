import test from 'node:test';
import assert from 'node:assert/strict';

import { base58Decode, base58Encode, hexDecode, hexEncode } from './encoding.ts';

test('base58 round trips bytes with leading zero bytes', () => {
  const bytes = new Uint8Array([0, 0, 0, 0, 1, 2, 3, 254, 255]);
  assert.deepEqual(base58Decode(base58Encode(bytes)), bytes);
});

test('base58 round trips the empty input', () => {
  assert.equal(base58Encode(new Uint8Array(0)), '');
  assert.deepEqual(base58Decode(''), new Uint8Array(0));
});

test('base58 encodes 32 zero bytes as 32 leading ones', () => {
  assert.equal(base58Encode(new Uint8Array(32)), '1'.repeat(32));
});

test('base58 rejects characters outside the Bitcoin alphabet', () => {
  for (const invalid of ['0', 'O', 'I', 'l', '+', '/']) {
    assert.throws(() => base58Decode(invalid), Error);
  }
});

test('hex round trips bytes', () => {
  const bytes = new Uint8Array([0x00, 0x01, 0x0f, 0x10, 0x7f, 0x80, 0xab, 0xff]);
  assert.equal(hexEncode(bytes), '00010f107f80abff');
  assert.deepEqual(hexDecode('00010f107f80abff'), bytes);
});

test('hexEncode emits lowercase', () => {
  assert.equal(hexEncode(new Uint8Array([0xde, 0xad, 0xbe, 0xef])), 'deadbeef');
});

test('hexDecode rejects odd length and non-hex input', () => {
  assert.throws(() => hexDecode('abc'), Error);
  assert.throws(() => hexDecode('0g'), Error);
});
