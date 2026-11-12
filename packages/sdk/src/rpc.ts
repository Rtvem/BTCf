// JSON-RPC client of a BTCf node (docs/RPC.md).

import type { Keypair } from './keys.ts';
import { signTransaction, toBase64 } from './transaction.ts';
import type { Instruction, PqSigner } from './transaction.ts';
import { base58Encode } from './encoding.ts';

export class RpcError extends Error {
  readonly code: number;

  constructor(code: number, message: string) {
    super(message);
    this.code = code;
  }
}

export interface Ledger {
  reserveTotal: number; reserveCommitted: number; reserveFree: number;
  supply: number; pending: number; supplyEffective: number; liquid: number;
  poolAssets: number; poolShares: number; unvestedRewards: number; unbondingTotal: number;
  validatorUnclaimed: number; epoch: number; epochStartTs: number; epochEndTs: number; vestEndTs: number;
  accSupplySeconds: string; coverage: { sats: number; fsat: number }; sharePrice: { assets: number; shares: number };
  annualRate: string; validatorShare: string; stakerShare: string; asOf: number;
}

export interface Account {
  btcf: number; sbtcf: number; sbtcfValue: number;
  postQuantum?: boolean;
  /** Hex ML-DSA-65 public key registered on chain, when the node reports it. */
  postQuantumKey?: string | null;
}

export interface SendResult {
  signature: string;
  /** Milliseconds from sending to the node accepting the transaction (transmission). */
  acceptedMs: number;
  /** Milliseconds from sending to finalization (with BFT finality, confirmation = finality). */
  finalizedMs: number;
  /** `null` on success, otherwise the reason (the fee was still paid). */
  err: string | null;
}

export class BtcfRpc {
  readonly url: string;
  /** A call that has not answered after this long fails instead of hanging forever. */
  readonly timeoutMs: number;
  private id = 0;

  constructor(url = 'http://127.0.0.1:8899', timeoutMs = 15_000) {
    this.url = url;
    this.timeoutMs = timeoutMs;
  }

  async call<T = unknown>(method: string, params: unknown[] = []): Promise<T> {
    this.id += 1;
    const res = await fetch(this.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: this.id, method, params }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) throw new RpcError(res.status, `HTTP ${res.status}`);
    const body = (await res.json()) as { result?: T; error?: { code: number; message: string } };
    if (body.error) throw new RpcError(body.error.code, body.error.message);
    return body.result as T;
  }

  async latestBlockhash(): Promise<string> {
    const r = await this.call<{ value: { blockhash: string } }>('getLatestBlockhash');
    return r.value.blockhash;
  }

  slot(): Promise<number> {
    return this.call<number>('getSlot');
  }

  account(pubkey: string): Promise<Account> {
    return this.call<Account>('btcf_getAccount', [pubkey]);
  }

  ledger(): Promise<Ledger> {
    return this.call<Ledger>('btcf_getLedger');
  }

  async status(signature: string): Promise<{ err: string | null } | null> {
    const r = await this.call<{ value: ({ err: string | null } | null)[] }>('getSignatureStatuses', [[signature]]);
    return r.value[0];
  }

  /** Network fee of a set of instructions signed by `signers` (0 for federation/system ones). */
  async fee(instructions: Instruction[], signers: Keypair[], pq: PqSigner[] = []): Promise<number> {
    const tx = await signTransaction(instructions, signers, await this.latestBlockhash(), pq);
    const r = await this.call<{ value: number }>('getFeeForMessage', [toBase64(tx.message.bytes)]);
    return r.value;
  }

  /** Signs, sends and waits for finalization. Throws if the node rejects the transaction. */
  async send(instructions: Instruction[], signers: Keypair[], timeoutMs = 60_000, pq: PqSigner[] = []): Promise<SendResult> {
    const tx = await signTransaction(instructions, signers, await this.latestBlockhash(), pq);
    const t0 = performance.now();
    const signature = await this.call<string>('sendTransaction', [toBase64(tx.wire), { encoding: 'base64' }]);
    const acceptedMs = performance.now() - t0;
    if (signature !== base58Encode(tx.signature)) throw new Error('the node returned another signature');
    // The transaction is out: a status read that fails (slow or briefly unreachable node) is retried
    // until the deadline rather than reported as a failed send.
    let lastError: unknown = null;
    for (;;) {
      let s: { err: string | null } | null = null;
      try {
        s = await this.status(signature);
        lastError = null;
      } catch (e) {
        lastError = e;
      }
      if (s) return { signature, acceptedMs, finalizedMs: performance.now() - t0, err: s.err };
      if (performance.now() - t0 > timeoutMs) {
        const why = lastError instanceof Error ? ` (${lastError.message})` : '';
        throw new Error(`transaction ${signature} not finalized after ${timeoutMs} ms${why}`);
      }
      await new Promise((r) => setTimeout(r, 100));
    }
  }
}
