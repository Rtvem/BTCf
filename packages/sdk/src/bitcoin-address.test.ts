import test from 'node:test';
import assert from 'node:assert/strict';

import { segwitScript } from './bitcoin-address.ts';
import { hexEncode } from './encoding.ts';

test('BIP-173 P2WPKH mainnet vector (uppercase address)', () => {
  const script = segwitScript('BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4', 'mainnet');
  assert.equal(hexEncode(script), '0014751e76e8199196d454941c45d1b3a323f1433bd6');
});

test('BIP-173 P2WSH testnet vector', () => {
  const script = segwitScript(
    'tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7',
    'testnet',
  );
  assert.equal(hexEncode(script), '00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262');
});

test('BIP-350 taproot mainnet vector', () => {
  const script = segwitScript(
    'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0',
    'mainnet',
  );
  assert.equal(hexEncode(script), '512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
});

test('rejects addresses with the wrong network hrp', () => {
  assert.throws(
    () => segwitScript('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', 'testnet'),
    Error,
  );
  assert.throws(
    () => segwitScript(
      'tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7',
      'mainnet',
    ),
    Error,
  );
  assert.throws(
    () => segwitScript('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', 'regtest'),
    Error,
  );
});

test('rejects a bech32m checksum on a witness version 0 address', () => {
  assert.throws(
    () => segwitScript('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh', 'mainnet'),
    Error,
  );
});

test('rejects mixed-case addresses', () => {
  assert.throws(
    () => segwitScript('bc1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4', 'mainnet'),
    Error,
  );
});

test('signet uses the tb hrp like testnet', () => {
  const address = 'tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7';
  assert.deepEqual(segwitScript(address, 'signet'), segwitScript(address, 'testnet'));
});
