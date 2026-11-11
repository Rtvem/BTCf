export type BitcoinNetwork = 'regtest' | 'signet' | 'testnet' | 'mainnet';

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;

const HRP_BY_NETWORK: Record<BitcoinNetwork, string> = {
  regtest: 'bcrt',
  signet: 'tb',
  testnet: 'tb',
  mainnet: 'bc',
};

function polymod(values: number[]): number {
  const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let checksum = 1;
  for (let i = 0; i < values.length; i += 1) {
    const top = checksum >>> 25;
    checksum = (((checksum & 0x1ffffff) << 5) ^ values[i]) >>> 0;
    for (let j = 0; j < 5; j += 1) {
      if (((top >>> j) & 1) === 1) {
        checksum = (checksum ^ generators[j]) >>> 0;
      }
    }
  }
  return checksum;
}

function hrpExpand(hrp: string): number[] {
  const expanded: number[] = [];
  for (let i = 0; i < hrp.length; i += 1) {
    expanded.push(hrp.charCodeAt(i) >>> 5);
  }
  expanded.push(0);
  for (let i = 0; i < hrp.length; i += 1) {
    expanded.push(hrp.charCodeAt(i) & 0x1f);
  }
  return expanded;
}

function convertBits(
  values: number[],
  fromBits: number,
  toBits: number,
  pad: boolean,
): number[] | null {
  let accumulator = 0;
  let bits = 0;
  const result: number[] = [];
  const maxValue = (1 << toBits) - 1;

  for (let i = 0; i < values.length; i += 1) {
    const value = values[i];
    if (value < 0 || (value >>> fromBits) !== 0) {
      return null;
    }
    accumulator = (accumulator << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      result.push((accumulator >>> bits) & maxValue);
    }
  }

  if (pad) {
    if (bits > 0) {
      result.push((accumulator << (toBits - bits)) & maxValue);
    }
  } else if (bits >= fromBits || ((accumulator << (toBits - bits)) & maxValue) !== 0) {
    return null;
  }

  return result;
}

export function segwitScript(address: string, network: BitcoinNetwork): Uint8Array {
  if (address.length === 0 || address.length > 90) {
    throw new Error('Invalid bech32 address length');
  }

  const hasLowercase = address !== address.toUpperCase();
  const hasUppercase = address !== address.toLowerCase();
  if (hasLowercase && hasUppercase) {
    throw new Error('Mixed-case bech32 address');
  }

  const normalized = address.toLowerCase();
  const separator = normalized.lastIndexOf('1');
  if (separator < 1 || separator + 7 > normalized.length) {
    throw new Error('Invalid bech32 separator position');
  }

  const hrp = normalized.slice(0, separator);
  if (hrp !== HRP_BY_NETWORK[network]) {
    throw new Error(`Address does not belong to ${network}`);
  }

  const data: number[] = [];
  for (let i = separator + 1; i < normalized.length; i += 1) {
    const value = BECH32_CHARSET.indexOf(normalized[i]);
    if (value === -1) {
      throw new Error('Invalid bech32 character');
    }
    data.push(value);
  }

  const checksum = polymod([...hrpExpand(hrp), ...data]);
  let encoding: 'bech32' | 'bech32m';
  if (checksum === BECH32_CONST) {
    encoding = 'bech32';
  } else if (checksum === BECH32M_CONST) {
    encoding = 'bech32m';
  } else {
    throw new Error('Invalid bech32 checksum');
  }

  const payload = data.slice(0, -6);
  if (payload.length === 0) {
    throw new Error('Missing witness version');
  }

  const version = payload[0];
  if (version > 16) {
    throw new Error('Invalid witness version');
  }

  const program = convertBits(payload.slice(1), 5, 8, false);
  if (program === null) {
    throw new Error('Invalid witness program padding');
  }
  if (program.length < 2 || program.length > 40) {
    throw new Error('Invalid witness program length');
  }

  if (version === 0) {
    if (encoding !== 'bech32') {
      throw new Error('Witness version 0 requires bech32');
    }
    if (program.length !== 20 && program.length !== 32) {
      throw new Error('Witness version 0 program must be 20 or 32 bytes');
    }
  } else if (encoding !== 'bech32m') {
    throw new Error('Witness versions 1-16 require bech32m');
  }

  const script = new Uint8Array(2 + program.length);
  script[0] = version === 0 ? 0x00 : 0x50 + version;
  script[1] = program.length;
  script.set(program, 2);
  return script;
}
