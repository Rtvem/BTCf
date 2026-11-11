// Exact decimal amounts: 1 BTCf = 10^8 fsat, 1 BTC = 10^8 sats. No floating point.

export const UNIT = 100_000_000n;

/** "0.5" → 50000000n. Up to 8 decimals; throws on anything else. */
export function parseAmount(s: string): bigint {
  const t = s.trim();
  const m = /^(\d*)(?:\.(\d{0,8}))?$/.exec(t);
  if (!m || (m[1] === '' && (m[2] ?? '') === '')) throw new Error(`montant invalide : « ${s} » (8 décimales au plus)`);
  const int = BigInt(m[1] === '' ? '0' : m[1]);
  const frac = BigInt((m[2] ?? '').padEnd(8, '0'));
  const v = int * UNIT + frac;
  if (v > 0xffffffffffffffffn) throw new Error('montant trop grand');
  return v;
}

/** 123456789n → "1.23456789". */
export function formatAmount(units: bigint | number, decimals = 8): string {
  const v = BigInt(units);
  const neg = v < 0n;
  const a = neg ? -v : v;
  const s = `${a / UNIT}.${(a % UNIT).toString().padStart(8, '0')}`;
  const trimmed = decimals >= 8 ? s : s.slice(0, s.length - (8 - decimals));
  return (neg ? '-' : '') + trimmed;
}

/** An exact ratio a/b as a decimal string with `digits` decimals (rounded down). */
export function ratio(a: bigint | number, b: bigint | number, digits = 6): string {
  const x = BigInt(a);
  const y = BigInt(b);
  if (y === 0n) return '—';
  const scale = 10n ** BigInt(digits);
  const q = (x * scale) / y;
  return `${q / scale}.${(q % scale).toString().padStart(digits, '0')}`;
}
