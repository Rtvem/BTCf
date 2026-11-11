// The two built-in programs of the BTCf chain (crates/btcf-runtime/src/instruction.rs).
// Data is bincode of a Rust enum: u32 LE variant index, u64 LE integers, Vec<u8> prefixed by
// a u64 LE length, [u8; 32] raw, Vec<Pubkey> prefixed by a u64 LE length.

import { hexDecode } from './encoding.ts';
import { PublicKey } from './keys.ts';
import type { AccountMeta, Instruction } from './transaction.ts';

const ascii = (s: string): Uint8Array => new TextEncoder().encode(s);

export const TOKEN_PROGRAM = new PublicKey(ascii('BTCf-token-program-v1___________'));
export const BANK_PROGRAM = new PublicKey(ascii('BTCf-bank-program-v1____________'));

class Writer {
  private readonly parts: number[] = [];

  u32(n: number): this {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n, true);
    this.parts.push(...b);
    return this;
  }

  u64(n: bigint | number): this {
    const v = BigInt(n);
    if (v < 0n || v > 0xffffffffffffffffn) throw new Error('u64 out of range');
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, v, true);
    this.parts.push(...b);
    return this;
  }

  raw(bytes: Uint8Array): this {
    this.parts.push(...bytes);
    return this;
  }

  bytes32(bytes: Uint8Array): this {
    if (bytes.length !== 32) throw new Error('expected 32 bytes');
    return this.raw(bytes);
  }

  vec(bytes: Uint8Array): this {
    return this.u64(bytes.length).raw(bytes);
  }

  done(): Uint8Array {
    return Uint8Array.from(this.parts);
  }
}

const w = (pubkey: PublicKey, isSigner: boolean): AccountMeta => ({ pubkey, isSigner, isWritable: true });
const ro = (pubkey: PublicKey, isSigner: boolean): AccountMeta => ({ pubkey, isSigner, isWritable: false });
const bank = (data: Uint8Array, accounts: AccountMeta[]): Instruction => ({ programId: BANK_PROGRAM, accounts, data });
const attesters = (by: PublicKey[]): AccountMeta[] => by.map((k) => ro(k, true));

/** A Bitcoin txid as Bitcoin tools display it → the chain's internal byte order (reversed). */
export function txidBytes(displayHex: string): Uint8Array {
  const b = hexDecode(displayHex);
  if (b.length !== 32) throw new Error('a txid is 32 bytes');
  return b.reverse();
}

export function transfer(from: PublicKey, to: PublicKey, amountFsat: bigint | number): Instruction {
  return { programId: TOKEN_PROGRAM, accounts: [w(from, true), w(to, false)], data: new Writer().u32(0).u64(amountFsat).done() };
}

export function transferShares(from: PublicKey, to: PublicKey, shares: bigint | number): Instruction {
  return { programId: TOKEN_PROGRAM, accounts: [w(from, true), w(to, false)], data: new Writer().u32(1).u64(shares).done() };
}

export function deposit(recipient: PublicKey, txid: Uint8Array, vout: number, sats: bigint | number, by: PublicKey[]): Instruction {
  return bank(new Writer().u32(0).bytes32(txid).u32(vout).u64(sats).done(), [w(recipient, false), ...attesters(by)]);
}

export function requestRedeem(owner: PublicKey, amountFsat: bigint | number, minSatsOut: bigint | number, scriptPubkey: Uint8Array): Instruction {
  return bank(new Writer().u32(1).u64(amountFsat).u64(minSatsOut).vec(scriptPubkey).done(), [w(owner, true)]);
}

export function settleRedeem(id: bigint | number, btcTxid: Uint8Array, by: PublicKey[]): Instruction {
  return bank(new Writer().u32(2).u64(id).bytes32(btcTxid).done(), attesters(by));
}

export function refundRedeem(owner: PublicKey, id: bigint | number, by: PublicKey[]): Instruction {
  return bank(new Writer().u32(3).u64(id).done(), [w(owner, false), ...attesters(by)]);
}

export function stake(owner: PublicKey, amountFsat: bigint | number, minSharesOut: bigint | number = 0): Instruction {
  return bank(new Writer().u32(4).u64(amountFsat).u64(minSharesOut).done(), [w(owner, true)]);
}

export function requestUnstake(owner: PublicKey, shares: bigint | number, minAssetsOut: bigint | number = 0): Instruction {
  return bank(new Writer().u32(5).u64(shares).u64(minAssetsOut).done(), [w(owner, true)]);
}

export function claimUnstake(owner: PublicKey, ticket: bigint | number): Instruction {
  return bank(new Writer().u32(6).u64(ticket).done(), [w(owner, true)]);
}

export function claimValidatorRewards(validator: PublicKey): Instruction {
  return bank(new Writer().u32(7).done(), [w(validator, true)]);
}

export function advanceEpoch(): Instruction {
  return bank(new Writer().u32(8).done(), []);
}

export function writeDownReserve(sats: bigint | number, by: PublicKey[]): Instruction {
  return bank(new Writer().u32(9).u64(sats).done(), attesters(by));
}

export function writeUpReserve(sats: bigint | number, by: PublicKey[]): Instruction {
  return bank(new Writer().u32(10).u64(sats).done(), attesters(by));
}

export function setValidators(validators: PublicKey[], by: PublicKey[]): Instruction {
  const wr = new Writer().u32(11).u64(validators.length);
  for (const v of validators) wr.raw(v.bytes);
  return bank(wr.done(), attesters(by));
}

export function attestDeposit(recipient: PublicKey, txid: Uint8Array, vout: number, sats: bigint | number, validator: PublicKey): Instruction {
  return bank(new Writer().u32(12).bytes32(txid).u32(vout).u64(sats).done(), [w(recipient, false), ro(validator, true)]);
}

export function attestSettle(id: bigint | number, btcTxid: Uint8Array, validator: PublicKey): Instruction {
  return bank(new Writer().u32(13).u64(id).bytes32(btcTxid).done(), [ro(validator, true)]);
}

/** Locks the BTCf that covers one bitcoin at the current rate: the account becomes a validator candidate. */
export function join(account: PublicKey): Instruction {
  return bank(new Writer().u32(14).done(), [w(account, true)]);
}

/** The compressed Bitcoin key (33 bytes) for the reserve multisig; refused before the right to vote. */
export function declareSigner(account: PublicKey, key: Uint8Array): Instruction {
  if (key.length !== 33 || (key[0] !== 2 && key[0] !== 3)) throw new Error('a compressed Bitcoin key is 33 bytes starting with 02 or 03');
  return bank(new Writer().u32(15).vec(key).done(), [ro(account, true)]);
}

/** One probation check: the candidate states the latest block hash it saw. */
export function check(account: PublicKey, blockhash: Uint8Array): Instruction {
  return bank(new Writer().u32(16).bytes32(blockhash).done(), [ro(account, true)]);
}

/** Stops validating and unlocks the bond. */
export function leave(account: PublicKey): Instruction {
  return bank(new Writer().u32(17).done(), [w(account, true)]);
}
