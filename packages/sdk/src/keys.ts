// Ed25519 keys through WebCrypto (browsers and Node ≥ 20): no cryptographic dependency.
// Test-network keys only. A keypair file is the Solana CLI format: JSON array of 64 bytes
// (32-byte seed, then the 32-byte public key).

import { base58Decode, base58Encode } from './encoding.ts';

const PKCS8_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

export class PublicKey {
  readonly bytes: Uint8Array;

  constructor(value: Uint8Array | string) {
    const bytes = typeof value === 'string' ? base58Decode(value) : value;
    if (bytes.length !== 32) throw new Error('a public key is 32 bytes');
    this.bytes = Uint8Array.from(bytes);
  }

  toBase58(): string {
    return base58Encode(this.bytes);
  }

  toString(): string {
    return this.toBase58();
  }

  equals(other: PublicKey): boolean {
    return compareBytes(this.bytes, other.bytes) === 0;
  }
}

export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function base64UrlDecode(s: string): Uint8Array {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export class Keypair {
  readonly publicKey: PublicKey;
  readonly seed: Uint8Array;
  private readonly key: CryptoKey;

  private constructor(seed: Uint8Array, publicKey: PublicKey, key: CryptoKey) {
    this.seed = seed;
    this.publicKey = publicKey;
    this.key = key;
  }

  /** Keypair from a 32-byte secret seed (deterministic, like `Keypair::new_from_array`). */
  static async fromSeed(seed: Uint8Array): Promise<Keypair> {
    if (seed.length !== 32) throw new Error('an ed25519 seed is 32 bytes');
    const pkcs8 = new Uint8Array(48);
    pkcs8.set(PKCS8_ED25519_PREFIX);
    pkcs8.set(seed, 16);
    const key = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
    const jwk = await crypto.subtle.exportKey('jwk', key);
    if (!jwk.x) throw new Error('could not derive the public key');
    return new Keypair(Uint8Array.from(seed), new PublicKey(base64UrlDecode(jwk.x)), key);
  }

  static async generate(): Promise<Keypair> {
    return Keypair.fromSeed(crypto.getRandomValues(new Uint8Array(32)));
  }

  /** Solana CLI keypair file contents (array of 64 numbers). */
  static async fromSolanaJson(json: string | number[]): Promise<Keypair> {
    const arr = typeof json === 'string' ? (JSON.parse(json) as number[]) : json;
    if (!Array.isArray(arr) || arr.length !== 64) throw new Error('expected a JSON array of 64 bytes');
    const kp = await Keypair.fromSeed(Uint8Array.from(arr.slice(0, 32)));
    if (compareBytes(kp.publicKey.bytes, Uint8Array.from(arr.slice(32))) !== 0) {
      throw new Error('the public key does not match the secret');
    }
    return kp;
  }

  toSolanaJson(): string {
    return JSON.stringify([...this.seed, ...this.publicKey.bytes]);
  }

  async sign(message: Uint8Array): Promise<Uint8Array> {
    return new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, this.key, message));
  }
}

export async function verify(publicKey: PublicKey, signature: Uint8Array, message: Uint8Array): Promise<boolean> {
  const key = await crypto.subtle.importKey('raw', publicKey.bytes, { name: 'Ed25519' }, false, ['verify']);
  return crypto.subtle.verify({ name: 'Ed25519' }, key, signature, message);
}
