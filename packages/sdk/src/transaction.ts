// Solana "legacy" transactions, byte-compatible with `solana_transaction::Transaction` serialized
// with bincode (the node's wire format): compact-u16 lengths, header, account keys, blockhash,
// compiled instructions. Account order follows `solana-message`: fee payer first, then writable
// signers, read-only signers, writable non-signers, read-only non-signers, each group sorted
// by key bytes.

import { base58Decode } from './encoding.ts';
import { pqAuthPlaceholder, PQ_PROGRAM } from './instructions.ts';
import { compareBytes, Keypair, PublicKey } from './keys.ts';

/** ML-DSA-65 signature length (FIPS 204). */
export const PQ_SIGNATURE_LEN = 3309;

/** An account's ML-DSA signer. `sign` covers the message with every PQ instruction still empty. */
export interface PqSigner {
  owner: PublicKey;
  sign(payload: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

export interface AccountMeta {
  pubkey: PublicKey;
  isSigner: boolean;
  isWritable: boolean;
}

export interface Instruction {
  programId: PublicKey;
  accounts: AccountMeta[];
  data: Uint8Array;
}

/** Transactions larger than this are rejected by the runtime (`btcf_runtime::MAX_TX_SIZE`).
 *  An ML-DSA-65 signature alone is 3309 bytes, so this is not Solana's 1232. */
export const MAX_TX_SIZE = 12 * 1024;

export function compactU16(n: number): number[] {
  if (n < 0 || n > 0xffff) throw new Error('compact-u16 out of range');
  const out: number[] = [];
  let rest = n;
  for (;;) {
    let byte = rest & 0x7f;
    rest >>= 7;
    if (rest === 0) {
      out.push(byte);
      return out;
    }
    byte |= 0x80;
    out.push(byte);
  }
}

interface KeyMeta {
  key: PublicKey;
  signer: boolean;
  writable: boolean;
}

export interface CompiledMessage {
  bytes: Uint8Array;
  accountKeys: PublicKey[];
  numRequiredSignatures: number;
}

export function compileMessage(instructions: Instruction[], payer: PublicKey, recentBlockhash: string): CompiledMessage {
  const metas = new Map<string, KeyMeta>();
  const touch = (key: PublicKey, signer: boolean, writable: boolean): void => {
    const id = key.toBase58();
    const m = metas.get(id);
    if (m) {
      m.signer ||= signer;
      m.writable ||= writable;
    } else {
      metas.set(id, { key, signer, writable });
    }
  };
  touch(payer, true, true);
  for (const ix of instructions) {
    for (const a of ix.accounts) touch(a.pubkey, a.isSigner, a.isWritable);
    touch(ix.programId, false, false);
  }
  const payerId = payer.toBase58();
  const rest = [...metas.values()].filter((m) => m.key.toBase58() !== payerId);
  rest.sort((a, b) => compareBytes(a.key.bytes, b.key.bytes));
  const group = (signer: boolean, writable: boolean): KeyMeta[] =>
    rest.filter((m) => m.signer === signer && m.writable === writable);
  const ordered: KeyMeta[] = [metas.get(payerId)!, ...group(true, true), ...group(true, false), ...group(false, true), ...group(false, false)];
  const numSigners = ordered.filter((m) => m.signer).length;
  const numReadonlySigned = ordered.filter((m) => m.signer && !m.writable).length;
  const numReadonlyUnsigned = ordered.filter((m) => !m.signer && !m.writable).length;
  const index = new Map(ordered.map((m, i) => [m.key.toBase58(), i]));

  const blockhash = base58Decode(recentBlockhash);
  if (blockhash.length !== 32) throw new Error('a blockhash is 32 bytes');
  const out: number[] = [numSigners, numReadonlySigned, numReadonlyUnsigned];
  out.push(...compactU16(ordered.length));
  for (const m of ordered) out.push(...m.key.bytes);
  out.push(...blockhash);
  out.push(...compactU16(instructions.length));
  for (const ix of instructions) {
    out.push(index.get(ix.programId.toBase58())!);
    out.push(...compactU16(ix.accounts.length));
    for (const a of ix.accounts) out.push(index.get(a.pubkey.toBase58())!);
    out.push(...compactU16(ix.data.length));
    out.push(...ix.data);
  }
  return { bytes: Uint8Array.from(out), accountKeys: ordered.map((m) => m.key), numRequiredSignatures: numSigners };
}

export interface SignedTransaction {
  /** Wire bytes, as `sendTransaction` expects them (base64-encode them). */
  wire: Uint8Array;
  /** The first signature: the transaction id. */
  signature: Uint8Array;
  message: CompiledMessage;
}

/**
 * Signs `instructions`. The fee payer (`signers[0]`) pays the network fee in BTCf; any other
 * required signer must be among `signers`.
 */
export async function signTransaction(
  instructions: Instruction[],
  signers: Keypair[],
  recentBlockhash: string,
  pq: PqSigner[] = [],
): Promise<SignedTransaction> {
  if (signers.length === 0) throw new Error('at least one signer (the fee payer)');
  const payer = signers[0].publicKey;
  const body = pq.length === 0 ? instructions : [...instructions, ...pq.map((p) => pqAuthPlaceholder(p.owner))];
  const payload = compileMessage(body, payer, recentBlockhash);
  let message = payload;
  if (pq.length !== 0) {
    const pending = await Promise.all(pq.map(async (p) => ({ owner: p.owner, sig: await p.sign(payload.bytes), used: false })));
    const filled = body.map((ix) => {
      if (!ix.programId.equals(PQ_PROGRAM) || ix.data.length !== 0 || ix.accounts.length !== 1) return ix;
      const hit = pending.find((s) => !s.used && s.owner.equals(ix.accounts[0].pubkey));
      if (!hit) throw new Error(`missing ML-DSA signature of ${ix.accounts[0].pubkey.toBase58()}`);
      if (hit.sig.length !== PQ_SIGNATURE_LEN) throw new Error(`an ML-DSA-65 signature is ${PQ_SIGNATURE_LEN} bytes`);
      hit.used = true;
      return { ...ix, data: hit.sig };
    });
    if (pending.some((s) => !s.used)) throw new Error('an ML-DSA signature had no placeholder');
    message = compileMessage(filled, payer, recentBlockhash);
  }
  const sigs: Uint8Array[] = [];
  for (const key of message.accountKeys.slice(0, message.numRequiredSignatures)) {
    const kp = signers.find((s) => s.publicKey.equals(key));
    if (!kp) throw new Error(`missing signature of ${key.toBase58()}`);
    sigs.push(await kp.sign(message.bytes));
  }
  const wire: number[] = [...compactU16(sigs.length)];
  for (const s of sigs) wire.push(...s);
  wire.push(...message.bytes);
  if (wire.length > MAX_TX_SIZE) throw new Error(`transaction too large (${wire.length} > ${MAX_TX_SIZE} bytes)`);
  return { wire: Uint8Array.from(wire), signature: sigs[0], message };
}

export function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
