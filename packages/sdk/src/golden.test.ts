// The SDK must produce exactly the bytes the Rust runtime expects: docs/instruction-vectors.json is
// generated and frozen by crates/btcf-runtime/tests/golden.rs.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { hexDecode, hexEncode } from './encoding.ts';
import * as ix from './instructions.ts';
import { Keypair, PublicKey, verify } from './keys.ts';
import { signTransaction } from './transaction.ts';
import type { Instruction } from './transaction.ts';
import { formatAmount, parseAmount, ratio } from './amount.ts';

interface Vector {
  name: string;
  program: string;
  data: string;
  accounts: { pubkey: string; signer: boolean; writable: boolean }[];
}

const vectors = JSON.parse(readFileSync(new URL('../../../docs/instruction-vectors.json', import.meta.url), 'utf8')) as {
  tokenProgram: string;
  bankProgram: string;
  pqProgram: string;
  instructions: Vector[];
  signedTransfer: { secretSeed: string; payer: string; to: string; amount: number; blockhash: string; wireHex: string };
};

const byName = new Map(vectors.instructions.map((v) => [v.name, v]));
const keyOf = (name: string, i: number): PublicKey => new PublicKey(byName.get(name)!.accounts[i].pubkey);

test('program ids', () => {
  assert.equal(ix.TOKEN_PROGRAM.toBase58(), vectors.tokenProgram);
  assert.equal(ix.BANK_PROGRAM.toBase58(), vectors.bankProgram);
  assert.equal(ix.PQ_PROGRAM.toBase58(), vectors.pqProgram);
});

test('every instruction encodes like the Rust runtime', () => {
  const a = keyOf('transfer', 0);
  const b = keyOf('transfer', 1);
  const v = byName.get('deposit')!.accounts.slice(1).map((m) => new PublicKey(m.pubkey));
  const decodeData = (name: string): Uint8Array => hexDecode(byName.get(name)!.data);
  // Rebuild each instruction from the fields visible in the frozen data.
  const rr = decodeData('request_redeem');
  const ours: [string, Instruction][] = [
    ['transfer', ix.transfer(a, b, 123_456_789)],
    ['transfer_shares', ix.transferShares(a, b, 42)],
    ['deposit', ix.deposit(a, new Uint8Array(32).fill(0xaa), 7, 100_000_000, v)],
    ['request_redeem', ix.requestRedeem(a, 50_000_000, 49_000_000, rr.slice(rr.length - 4))],
    ['settle_redeem', ix.settleRedeem(3, new Uint8Array(32).fill(0xdd), v)],
    ['refund_redeem', ix.refundRedeem(a, 4, v)],
    ['stake', ix.stake(a, 10_000_000, 9_999_000)],
    ['request_unstake', ix.requestUnstake(a, 10_000_000, 1)],
    ['claim_unstake', ix.claimUnstake(a, 5)],
    ['claim_validator_rewards', ix.claimValidatorRewards(v[0])],
    ['advance_epoch', ix.advanceEpoch()],
    ['write_down_reserve', ix.writeDownReserve(1_000, v)],
    ['write_up_reserve', ix.writeUpReserve(2_000, v)],
    ['set_validators', ix.setValidators([new PublicKey(new Uint8Array(32).fill(1)), new PublicKey(new Uint8Array(32).fill(2))], v)],
    ['attest_deposit', ix.attestDeposit(a, new Uint8Array(32).fill(0x11), 3, 50_000, b)],
    ['attest_settle', ix.attestSettle(7, new Uint8Array(32).fill(0x22), b)],
    ['join', ix.join(a)],
    ['declare_signer', ix.declareSigner(a, new Uint8Array(33).fill(0x02))],
    ['check', ix.check(a, new Uint8Array(32).fill(0x33))],
    ['leave', ix.leave(a)],
    ['register_pq_key', ix.registerPqKey(a, new Uint8Array(ix.PQ_PUBLIC_KEY_LEN).fill(0x44))],
    ['pq_auth_placeholder', ix.pqAuthPlaceholder(a)],
  ];
  assert.equal(ours.length, vectors.instructions.length, 'every frozen instruction is covered');
  for (const [name, i] of ours) {
    const f = byName.get(name);
    assert.ok(f, `vector ${name}`);
    assert.equal(i.programId.toBase58(), f.program, `${name}: program`);
    assert.equal(hexEncode(i.data), f.data, `${name}: data`);
    assert.deepEqual(
      i.accounts.map((m) => ({ pubkey: m.pubkey.toBase58(), signer: m.isSigner, writable: m.isWritable })),
      f.accounts,
      `${name}: accounts`,
    );
  }
});

test('a signed transfer is byte-identical to the Rust transaction', async () => {
  const s = vectors.signedTransfer;
  const payer = await Keypair.fromSeed(hexDecode(s.secretSeed));
  assert.equal(payer.publicKey.toBase58(), s.payer);
  const tx = await signTransaction([ix.transfer(payer.publicKey, new PublicKey(s.to), s.amount)], [payer], s.blockhash);
  assert.equal(hexEncode(tx.wire), s.wireHex);
  assert.ok(await verify(payer.publicKey, tx.signature, tx.message.bytes));
});

test('keypair files round trip in the Solana format', async () => {
  const k = await Keypair.generate();
  const back = await Keypair.fromSolanaJson(k.toSolanaJson());
  assert.ok(back.publicKey.equals(k.publicKey));
  const bad = JSON.parse(k.toSolanaJson()) as number[];
  bad[40] ^= 1;
  await assert.rejects(Keypair.fromSolanaJson(bad));
});

test('amounts are exact', () => {
  assert.equal(parseAmount('1'), 100_000_000n);
  assert.equal(parseAmount('0.00000001'), 1n);
  assert.equal(parseAmount('.5'), 50_000_000n);
  assert.throws(() => parseAmount('0.000000001'));
  assert.throws(() => parseAmount('1e3'));
  assert.throws(() => parseAmount('-1'));
  assert.equal(formatAmount(123_456_789n), '1.23456789');
  assert.equal(formatAmount(5n, 2), '0.00');
  assert.equal(ratio(1, 3, 4), '0.3333');
  assert.equal(ratio(1, 0), '—');
  assert.equal(ix.txidBytes('00'.repeat(31) + 'ff')[0], 0xff);
});
