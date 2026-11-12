// ML-DSA-65 for the wallet, through crates/btcf-pq-wasm: the same fips204 code the chain verifies.
// The 32-byte seed is fresh randomness, not derived from the ed25519 seed.

const CONTEXT = new TextEncoder().encode('btcf-tx-mldsa65-v1');

export interface StoredWallet {
  /** Solana keypair file: 64 numbers, seed then public key. */
  solana: number[];
  /** 32-byte ML-DSA seed, when the file has a usable one. */
  pq: Uint8Array | null;
  /** The file contained an ML-DSA seed that is not 32 bytes. The ed25519 key is still usable. */
  pqRejected: boolean;
  /** A previous download or an explicit save marked this seed as stored in a file. */
  kept: boolean;
}

function byteList(value: unknown): number[] | null {
  if (!Array.isArray(value) || value.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return value as number[];
}

/** Keep a blob URL alive long enough for the browser to start saving the file. */
export const DOWNLOAD_URL_HOLD_MS = 1500;

export function releaseAfter(
  revoke: (url: string) => void,
  url: string,
  later: (fn: () => void, ms: number) => void,
  ms = DOWNLOAD_URL_HOLD_MS,
): void {
  later(() => revoke(url), ms);
}

/**
 * Builds the key file with `kept` already true, then publishes it.
 * If publishing throws, the flag is cleared again.
 */
export function withKeptFlag(build: (kept: boolean) => string, publish: (json: string) => void): string {
  const json = build(true);
  try {
    publish(json);
    return json;
  } catch (error) {
    build(false);
    throw error;
  }
}

/**
 * Stores a newly created ML-DSA seed. If the browser refuses (private mode),
 * the download must succeed: otherwise the only copy would vanish after the
 * chain has registered the key.
 */
export function saveOrDownload(save: () => void, download: () => void): void {
  try {
    save();
  } catch {
    download();
  }
}

/**
 * A seed that will be registered needs a file, not only sessionStorage: the session
 * disappears with the tab, and the chain keeps the public key.
 * `alreadyKept` means a file was imported or already downloaded.
 */
export function keepSeed(alreadyKept: boolean, hasPq: boolean, save: () => void, download: () => void): boolean {
  if (!hasPq) return true;
  if (!alreadyKept) download();
  try { save(); } catch { /* the session copy is optional once a file exists */ }
  return true;
}

/** True when the chain did not say which key it holds, or the local key is that one. */
export function pqKeysMatch(local: Uint8Array | null, chainHex: string | null | undefined): boolean {
  if (chainHex == null || chainHex === '') return true;
  if (!local) return false;
  const hex = [...local].map((b) => b.toString(16).padStart(2, '0')).join('');
  return hex === chainHex.toLowerCase();
}

/** Reads a wallet file. A broken ML-DSA seed does not discard the ed25519 key. */
export function parseStoredKey(text: string): StoredWallet {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error('fichier de clé illisible');
  }
  const solana = byteList(value);
  if (solana) {
    if (solana.length !== 64) throw new Error('fichier de clé illisible');
    return { solana, pq: null, pqRejected: false, kept: false };
  }
  if (!value || typeof value !== 'object' || !byteList((value as { ed25519?: unknown }).ed25519)) {
    throw new Error('fichier de clé illisible');
  }
  const ed = byteList((value as { ed25519: unknown }).ed25519)!;
  const raw = (value as { pq?: unknown }).pq;
  const kept = (value as { kept?: unknown }).kept === true;
  if (raw == null) return { solana: ed, pq: null, pqRejected: false, kept: false };
  const pq = byteList(raw);
  if (!pq || pq.length !== 32) return { solana: ed, pq: null, pqRejected: true, kept: false };
  return { solana: ed, pq: Uint8Array.from(pq), pqRejected: false, kept };
}
const PUBLIC_KEY_LEN = 1952;
const SIGNATURE_LEN = 3309;

interface Exports {
  memory: WebAssembly.Memory;
  btcf_alloc: (len: number) => number;
  btcf_free: (ptr: number, len: number) => void;
  btcf_mldsa_public_key: (seed: number, out: number) => void;
  btcf_mldsa_sign: (seed: number, rnd: number, ctx: number, ctxLen: number, msg: number, msgLen: number, out: number) => number;
  btcf_mldsa_verify: (pk: number, ctx: number, ctxLen: number, msg: number, msgLen: number, sig: number) => number;
}

function exportsOf(mod: WebAssembly.Instance): Exports {
  return mod.exports as unknown as Exports;
}

/** One shared attempt. A failure is forgotten so the next call can try again. */
export function shareAttempt<T>(start: () => Promise<T>): () => Promise<T> {
  let pending: Promise<T> | null = null;
  return () => {
    if (!pending) {
      pending = start().then(
        (value) => value,
        (err: unknown) => {
          pending = null;
          throw err;
        },
      );
    }
    return pending;
  };
}

async function wasmBytes(): Promise<ArrayBuffer> {
  const url = new URL('./btcf_pq.wasm', import.meta.url);
  if (url.protocol === 'file:') {
    const { readFile } = await import('node:fs/promises');
    const buf = await readFile(url);
    return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) as ArrayBuffer;
  }
  const res = await fetch(url);
  if (!res.ok) throw new Error('btcf_pq.wasm missing: build crates/btcf-pq-wasm for wasm32');
  return res.arrayBuffer();
}

const load = shareAttempt(async (): Promise<Exports> => {
  const bytes = await wasmBytes();
  const { instance } = await WebAssembly.instantiate(bytes);
  return exportsOf(instance);
});

function view(ex: Exports): Uint8Array {
  return new Uint8Array(ex.memory.buffer);
}

function write(ex: Exports, bytes: Uint8Array): number {
  const ptr = ex.btcf_alloc(bytes.length);
  view(ex).set(bytes, ptr);
  return ptr;
}

function read(ex: Exports, ptr: number, len: number): Uint8Array {
  return view(ex).slice(ptr, ptr + len);
}

async function publicKey(seed: Uint8Array): Promise<Uint8Array> {
  const ex = await load();
  const s = write(ex, seed);
  const out = ex.btcf_alloc(PUBLIC_KEY_LEN);
  ex.btcf_mldsa_public_key(s, out);
  const pk = read(ex, out, PUBLIC_KEY_LEN);
  ex.btcf_free(s, seed.length);
  ex.btcf_free(out, PUBLIC_KEY_LEN);
  return pk;
}

async function sign(seed: Uint8Array, rnd: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
  const ex = await load();
  const s = write(ex, seed);
  const r = write(ex, rnd);
  const c = write(ex, CONTEXT);
  const m = write(ex, message);
  const out = ex.btcf_alloc(SIGNATURE_LEN);
  const rc = ex.btcf_mldsa_sign(s, r, c, CONTEXT.length, m, message.length, out);
  const sig = read(ex, out, SIGNATURE_LEN);
  ex.btcf_free(s, seed.length);
  ex.btcf_free(r, rnd.length);
  ex.btcf_free(c, CONTEXT.length);
  ex.btcf_free(m, message.length);
  ex.btcf_free(out, SIGNATURE_LEN);
  if (rc !== 0) throw new Error('ML-DSA signature refused');
  return sig;
}

export class PqKeypair {
  readonly seed: Uint8Array;
  readonly publicKey: Uint8Array;

  private constructor(seed: Uint8Array, publicKey: Uint8Array) {
    this.seed = seed;
    this.publicKey = publicKey;
  }

  static async fromSeed(seed: Uint8Array): Promise<PqKeypair> {
    if (seed.length !== 32) throw new Error('an ML-DSA seed is 32 bytes');
    const pk = await publicKey(Uint8Array.from(seed));
    if (pk.length !== PUBLIC_KEY_LEN) throw new Error('an ML-DSA-65 public key is 1952 bytes');
    return new PqKeypair(Uint8Array.from(seed), pk);
  }

  static async generate(): Promise<PqKeypair> {
    return PqKeypair.fromSeed(crypto.getRandomValues(new Uint8Array(32)));
  }

  /** Hedged signature: fresh randomness, as FIPS 204 recommends. */
  sign(message: Uint8Array): Promise<Uint8Array> {
    return sign(this.seed, crypto.getRandomValues(new Uint8Array(32)), message);
  }

  /** `rnd = 0`. Tests compare this to the chain's vector. */
  signDeterministic(message: Uint8Array): Promise<Uint8Array> {
    return sign(this.seed, new Uint8Array(32), message);
  }
}

export async function verifyPq(publicKeyBytes: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  const ex = await load();
  const pk = write(ex, publicKeyBytes);
  const c = write(ex, CONTEXT);
  const m = write(ex, message);
  const s = write(ex, signature);
  const ok = ex.btcf_mldsa_verify(pk, c, CONTEXT.length, m, message.length, s);
  ex.btcf_free(pk, publicKeyBytes.length);
  ex.btcf_free(c, CONTEXT.length);
  ex.btcf_free(m, message.length);
  ex.btcf_free(s, signature.length);
  return ok === 1;
}
