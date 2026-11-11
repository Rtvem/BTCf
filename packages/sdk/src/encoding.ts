const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const HEX_DIGITS = '0123456789abcdef';

export function base58Encode(bytes: Uint8Array): string {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) {
    zeros += 1;
  }

  const digits: number[] = [];
  for (let i = zeros; i < bytes.length; i += 1) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j += 1) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }

  let result = '1'.repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    result += BASE58_ALPHABET[digits[i]];
  }
  return result;
}

export function base58Decode(s: string): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < s.length; i += 1) {
    const value = BASE58_ALPHABET.indexOf(s[i]);
    if (value === -1) {
      throw new Error(`Invalid base58 character "${s[i]}"`);
    }
    let carry = value;
    for (let j = 0; j < bytes.length; j += 1) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }

  let zeros = 0;
  while (zeros < s.length && s[zeros] === '1') {
    zeros += 1;
  }

  const result = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    result[zeros + i] = bytes[bytes.length - 1 - i];
  }
  return result;
}

function hexValue(char: string): number {
  if (char >= '0' && char <= '9') {
    return char.charCodeAt(0) - 48;
  }
  if (char >= 'a' && char <= 'f') {
    return char.charCodeAt(0) - 87;
  }
  if (char >= 'A' && char <= 'F') {
    return char.charCodeAt(0) - 55;
  }
  return -1;
}

export function hexEncode(bytes: Uint8Array): string {
  let result = '';
  for (let i = 0; i < bytes.length; i += 1) {
    const byte = bytes[i];
    result += HEX_DIGITS[byte >> 4];
    result += HEX_DIGITS[byte & 0x0f];
  }
  return result;
}

export function hexDecode(s: string): Uint8Array {
  if (s.length % 2 !== 0) {
    throw new Error('Hex string must have an even length');
  }
  const result = new Uint8Array(s.length / 2);
  for (let i = 0; i < result.length; i += 1) {
    const high = hexValue(s[2 * i]);
    const low = hexValue(s[2 * i + 1]);
    if (high === -1 || low === -1) {
      throw new Error('Invalid hex character');
    }
    result[i] = (high << 4) | low;
  }
  return result;
}
