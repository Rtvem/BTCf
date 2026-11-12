// The two built-in programs of the BTCf chain (crates/btcf-runtime/src/instruction.rs).
// Data is bincode of a Rust enum: u32 LE variant index, u64 LE integers, Vec<u8> prefixed by
// a u64 LE length, [u8; 32] raw, Vec<Pubkey> prefixed by a u64 LE length.

import { hexDecode } from './encoding.ts';
import { PublicKey } from './keys.ts';
import type { AccountMeta, Instruction } from './transaction.ts';

const ascii = (s: string): Uint8Array => new TextEncoder().encode(s);

export const TOKEN_PROGRAM = new PublicKey(ascii('BTCf-token-program-v1___________'));
export const BANK_PROGRAM = new PublicKey(ascii('BTCf-bank-program-v1____________'));
/** Built-in ML-DSA verification program. Its instruction data is the raw 3309-byte signature. */
export const PQ_PROGRAM = new PublicKey(ascii('BTCf-pq-auth-program-v1_________'));
export const PQ_PUBLIC_KEY_LEN = 1952;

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

/**
 * Registers the account's ML-DSA-65 key: from then on each of its transactions needs both an
 * ed25519 and an ML-DSA signature. The transaction must already carry a signature by the new key.
 */
export function registerPqKey(account: PublicKey, key: Uint8Array): Instruction {
  if (key.length !== PQ_PUBLIC_KEY_LEN) throw new Error(`an ML-DSA-65 public key is ${PQ_PUBLIC_KEY_LEN} bytes`);
  return bank(new Writer().u32(18).vec(key).done(), [ro(account, true)]);
}

/** Slot for `signer`'s ML-DSA signature; its data is filled in after the message is compiled. */
export function pqAuthPlaceholder(signer: PublicKey): Instruction {
  return { programId: PQ_PROGRAM, accounts: [ro(signer, true)], data: new Uint8Array(0) };
}

function bankVariant(ix: Instruction): number | null {
  if (!ix.programId.equals(BANK_PROGRAM) || ix.data.length < 4) return null;
  return new DataView(ix.data.buffer, ix.data.byteOffset, 4).getUint32(0, true);
}

export interface PreparedInstructions {
  instructions: Instruction[];
  /** The transaction must carry this account's ML-DSA signature. */
  needsPq: boolean;
  /** A validator stake is being locked and no ML-DSA public key was supplied yet. */
  needsNewKey: boolean;
}

/**
 * A protected account signs every transaction with ML-DSA. Locking a validator stake
 * (`Join`) registers the key in the same transaction when the chain does not have one yet.
 */
export function prepareForAccount(
  instructions: Instruction[],
  account: PublicKey,
  onChainPq: boolean,
  pqPublicKey: Uint8Array | null,
): PreparedInstructions {
  const has = (variant: number) => instructions.some((ix) => bankVariant(ix) === variant);
  if (has(14) && !onChainPq && !has(18)) {
    if (!pqPublicKey) return { instructions, needsPq: false, needsNewKey: true };
    const next = [registerPqKey(account, pqPublicKey), ...instructions];
    return { instructions: next, needsPq: true, needsNewKey: false };
  }
  const needsPq = onChainPq || has(18);
  if (needsPq && !pqPublicKey) throw new Error('ce compte est protégé par ML-DSA-65, mais cette graine n’est pas dans le navigateur');
  return { instructions, needsPq, needsNewKey: false };
}

/**
 * Loads or creates an ML-DSA key only when this transaction must carry one.
 * An ordinary transfer of an unprotected account does not touch the key.
 */
export async function resolvePreparedAccount(
  instructions: Instruction[],
  account: PublicKey,
  onChainPq: boolean,
  key: Uint8Array | null,
  seed: Uint8Array | null,
  loadSeed: (seed: Uint8Array) => Promise<Uint8Array>,
  generate: () => Promise<Uint8Array>,
): Promise<{ prepared: PreparedInstructions; key: Uint8Array | null }> {
  let current = key;
  if (onChainPq && !current && seed) current = await loadSeed(seed);
  let prepared = prepareForAccount(instructions, account, onChainPq, current);
  if (prepared.needsNewKey) {
    if (!current && seed) current = await loadSeed(seed);
    if (!current) current = await generate();
    prepared = prepareForAccount(instructions, account, onChainPq, current);
  }
  return { prepared, key: current };
}

/** Fee of one ordinary transfer: the ed25519 signature, plus the ML-DSA signature when the account must send one. */
export function accountTxFee(feePerSignature: number, mlDsa: boolean): number {
  return feePerSignature * (mlDsa ? 2 : 1);
}

/** What this wallet pays. Epoch close and validator-reward claims are system transactions: the chain charges nothing, even with an ML-DSA signature. A stake always signs with ML-DSA. */
export function actionFee(feePerSignature: number, kind: 'transfer' | 'stake' | 'free', mlDsa: boolean): number {
  if (kind === 'free') return 0;
  return accountTxFee(feePerSignature, kind === 'stake' || mlDsa);
}

const TX_ERRORS: Record<string, string> = {
  // The chain uses this both when the signature is absent and when it does not verify under the registered key.
  MissingPqSignature: 'signature ML-DSA absente ou différente de la clé enregistrée',
  InvalidPqKey: 'clé ML-DSA refusée',
  InsufficientBalance: 'solde insuffisant (la mise d’un candidat validateur reste verrouillée)',
  InsufficientFundsForFee: 'pas assez de BTCf pour payer le frais réseau',
  BlockhashNotFound: 'transaction expirée, réessayez',
  AlreadyProcessed: 'transaction déjà traitée',
};

/** French explanation of a chain error, or null when it is not one of these. */
export function explainTxError(text: string): string | null {
  const key = Object.keys(TX_ERRORS).find((name) => text.includes(name));
  return key ? TX_ERRORS[key] : null;
}

/** One transaction at a time. A second call throws until the first is released. */
export function createSendGate(): () => () => void {
  let busy = false;
  return () => {
    if (busy) throw new Error('une transaction est déjà en cours');
    busy = true;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      busy = false;
    };
  };
}
