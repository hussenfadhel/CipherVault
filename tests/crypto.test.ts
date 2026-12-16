import { argon2id } from 'hash-wasm';
import { describe, expect, it } from 'vitest';
import { decryptText, encryptText, encryptWithParams, inspectMessage, PRESETS } from '../src/crypto/cipher';
import { base64Decode, base64Encode } from '../src/crypto/encoding';
import { CipherVaultError, type ErrorCode } from '../src/crypto/errors';
import { HEADER_BYTES, LEGACY_PREFIX, TAG_BYTES, parse } from '../src/crypto/format';

// Tests use the cheapest accepted preset to stay fast; the code path is identical.
const FAST = PRESETS.compatible;
const PASS = 'correct horse battery staple';

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (s: string) => new Uint8Array(s.match(/../g)!.map((h) => parseInt(h, 16)));

async function expectCode(p: Promise<unknown> | (() => unknown), code: ErrorCode) {
  try {
    await (typeof p === 'function' ? p() : p);
  } catch (e) {
    expect(e).toBeInstanceOf(CipherVaultError);
    expect((e as CipherVaultError).code).toBe(code);
    return;
  }
  throw new Error(`expected ${code}, but nothing was thrown`);
}

/** Decode a message to raw bytes, mutate, re-encode. */
function mutate(msg: string, fn: (b: Uint8Array) => Uint8Array): string {
  return base64Encode(fn(base64Decode(msg)!));
}

describe('primitives (known-answer tests)', () => {
  it('Argon2id matches the reference implementation test vector', async () => {
    // phc-winner-argon2 src/test.c, Argon2id v1.3: t=2, m=2^16, p=1, "password", "somesalt"
    const out = await argon2id({
      password: 'password',
      salt: 'somesalt',
      iterations: 2,
      memorySize: 1 << 16,
      parallelism: 1,
      hashLength: 32,
      outputType: 'hex',
    });
    expect(out).toBe('09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7');
  });

  it('WebCrypto AES-256-GCM matches NIST GCM test case 14', async () => {
    const key = await crypto.subtle.importKey('raw', new Uint8Array(32), 'AES-GCM', false, ['encrypt']);
    const out = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12), tagLength: 128 }, key, new Uint8Array(16)),
    );
    expect(hex(out)).toBe('cea7403d4d606b6e074ec5d3baf39d18' + 'd0d1c8a799996bf0265b98b5d48ab919');
  });
});

describe('format v1 stability', () => {
  // Produced by v1 with salt=00..0f, nonce=a0..ab, compatible preset. Must decrypt forever.
  const GOLDEN =
    'AQEBAABMAAIBAAECAwQFBgcICQoLDA0OD6ChoqOkpaanqKmqqyTQ5BVorYzWF+eg+ZtRKlamXpCHSMEiarM3ZyHmzJ5jqptP88IPe+8SWtvanMqbJYnzVAbSvvep2hopt3E6iX8';
  // The same message as written by CipherVault 1.0.0, with its text prefix.
  const GOLDEN_LEGACY = 'CipherVault:v1:' + GOLDEN;
  const GOLDEN_TEXT = 'CipherVault golden vector v1 — مرحبا 🔐';

  it('decrypts the committed golden vector', async () => {
    expect(await decryptText(GOLDEN, PASS)).toBe(GOLDEN_TEXT);
  });

  it('still decrypts messages carrying the 1.0.0 "CipherVault:v1:" prefix', async () => {
    expect(await decryptText(GOLDEN_LEGACY, PASS)).toBe(GOLDEN_TEXT);
    expect(await decryptText('  ' + GOLDEN_LEGACY.replace(/(.{30})/g, '$1\n'), PASS)).toBe(GOLDEN_TEXT);
  });

  it('re-encrypting with the same salt/nonce reproduces it byte for byte', async () => {
    const salt = new Uint8Array(16).map((_, i) => i);
    const nonce = new Uint8Array(12).map((_, i) => 0xa0 + i);
    expect(await encryptWithParams(GOLDEN_TEXT, PASS, FAST, salt, nonce)).toBe(GOLDEN);
  });

  it('exposes the documented header layout', () => {
    const env = parse(GOLDEN);
    expect(env.version).toBe(1);
    expect(env.kdfParams).toEqual({ memoryKiB: 19456, iterations: 2, parallelism: 1 });
    expect(hex(env.salt)).toBe('000102030405060708090a0b0c0d0e0f');
    expect(hex(env.nonce)).toBe('a0a1a2a3a4a5a6a7a8a9aaab');
    expect(env.header.length).toBe(37);
    expect(inspectMessage(GOLDEN)).toMatchObject({ algorithm: 'AES-256-GCM', kdf: 'Argon2id', tagBytes: 16 });
  });
});

describe('round trip', () => {
  const samples = [
    'hello',
    '',
    'Arabic: السلام عليكم — emoji: 👩‍💻🔐 — CJK: 秘密',
    'line1\nline2\r\n\ttabbed  ',
    'x'.repeat(200_000),
  ];
  for (const s of samples) {
    it(`preserves ${JSON.stringify(s.slice(0, 24))}${s.length > 24 ? '…' : ''}`, async () => {
      const msg = await encryptText(s, PASS, FAST);
      expect(msg.startsWith('AQEB')).toBe(true); // version 1, AES-256-GCM, Argon2id
      expect(msg).not.toContain(':');
      expect(await decryptText(msg, PASS)).toBe(s);
    });
  }

  it('uses the standard preset by default and records parameters in the message', async () => {
    const msg = await encryptText('default', PASS);
    expect(inspectMessage(msg).kdfParams).toEqual(PRESETS.standard);
    expect(await decryptText(msg, PASS)).toBe('default');
  });

  it('produces different output every time, with fresh salt and nonce', async () => {
    const a = parse(await encryptText('same', PASS, FAST));
    const b = parse(await encryptText('same', PASS, FAST));
    expect(hex(a.salt)).not.toBe(hex(b.salt));
    expect(hex(a.nonce)).not.toBe(hex(b.nonce));
    expect(hex(a.sealed)).not.toBe(hex(b.sealed));
  });

  it('survives line wrapping and surrounding whitespace from messengers', async () => {
    const msg = await encryptText('wrapped', PASS, FAST);
    const wrapped = '  \n' + msg.replace(/(.{20})/g, '$1\n') + '\n ';
    expect(await decryptText(wrapped, PASS)).toBe('wrapped');
  });

  it('treats NFC and NFD forms of a passphrase as the same passphrase', async () => {
    const nfc = 'café-über-ñandú';
    const msg = await encryptText('accents', nfc.normalize('NFC'), FAST);
    expect(await decryptText(msg, nfc.normalize('NFD'))).toBe('accents');
  });

  it('output uses no characters that messengers treat as formatting', async () => {
    const msg = await encryptText('a'.repeat(5000), PASS, FAST);
    expect(msg).toMatch(/^[A-Za-z0-9+/]+$/);
  });
});

describe('authentication', () => {
  it('rejects a wrong passphrase', async () => {
    const msg = await encryptText('secret', PASS, FAST);
    await expectCode(decryptText(msg, PASS + ' '), 'AUTH_FAILED');
    await expectCode(decryptText(msg, 'Correct horse battery staple'), 'AUTH_FAILED');
  });

  it('rejects an empty passphrase without deriving a key', async () => {
    const msg = await encryptText('secret', PASS, FAST);
    await expectCode(decryptText(msg, ''), 'EMPTY_PASSPHRASE');
    await expectCode(encryptText('secret', '', FAST), 'EMPTY_PASSPHRASE');
  });

  it('detects a modification anywhere in salt, nonce, ciphertext or tag', async () => {
    const msg = await encryptText('integrity matters', PASS, FAST);
    const total = HEADER_BYTES + 'integrity matters'.length + TAG_BYTES;
    const positions = [9, 20, 25, 36, HEADER_BYTES, HEADER_BYTES + 5, total - TAG_BYTES, total - 1];
    for (const pos of positions) {
      const bad = mutate(msg, (b) => {
        const c = b.slice();
        c[pos]! ^= 0x01;
        return c;
      });
      await expectCode(decryptText(bad, PASS), 'AUTH_FAILED');
    }
  });

  it('detects a changed KDF parameter that is still inside the bounds', async () => {
    const msg = await encryptText('params', PASS, FAST);
    const bad = mutate(msg, (b) => {
      const c = b.slice();
      c[7] = 3; // iterations 2 -> 3
      return c;
    });
    await expectCode(decryptText(bad, PASS), 'AUTH_FAILED');
  });

  it('detects truncation and appended data', async () => {
    const msg = await encryptText('length', PASS, FAST);
    await expectCode(decryptText(mutate(msg, (b) => b.slice(0, -1)), PASS), 'AUTH_FAILED');
    await expectCode(
      decryptText(
        mutate(msg, (b) => {
          const c = new Uint8Array(b.length + 1);
          c.set(b);
          return c;
        }),
        PASS,
      ),
      'AUTH_FAILED',
    );
  });
});

describe('strict payload validation (no key derivation is attempted)', () => {
  it('rejects text that is not a CipherVault message', async () => {
    await expectCode(decryptText('hello world', PASS), 'INVALID_FORMAT');
    await expectCode(decryptText('Hello, how are you?', PASS), 'INVALID_FORMAT');
    await expectCode(decryptText('ciphervault:v1:AAAA', PASS), 'INVALID_FORMAT');
    // Valid Base64 of the right length, but not a v1 header.
    await expectCode(decryptText(base64Encode(new Uint8Array(80).fill(7)), PASS), 'INVALID_FORMAT');
  });

  it('rejects unknown future versions with a clear code', async () => {
    await expectCode(decryptText('CipherVault:v2:AQEB', PASS), 'UNSUPPORTED_VERSION');
  });

  it('rejects invalid, padded or non-canonical Base64', async () => {
    const msg = await encryptText('b64', PASS, FAST);
    await expectCode(decryptText(msg + '=', PASS), 'INVALID_FORMAT');
    await expectCode(decryptText(msg.replace(/.$/, '_'), PASS), 'INVALID_FORMAT');
    await expectCode(decryptText(msg + '*', PASS), 'INVALID_FORMAT');
    expect(base64Decode('AAAAA')).toBeNull(); // length % 4 == 1
    expect(base64Decode('AB')).toBeNull(); // non-zero trailing bits
    expect(base64Decode('AA')).toEqual(new Uint8Array([0]));
  });

  it('rejects messages that are too short', async () => {
    await expectCode(decryptText(base64Encode(new Uint8Array(HEADER_BYTES + TAG_BYTES - 1)), PASS), 'INVALID_FORMAT');
  });

  it('rejects an unknown version byte, and one that disagrees with a legacy prefix', async () => {
    const msg = await encryptText('v', PASS, FAST);
    const v9 = mutate(msg, (b) => ((b[0] = 9), b));
    await expectCode(() => parse(v9), 'INVALID_FORMAT');
    await expectCode(() => parse(LEGACY_PREFIX + v9), 'INVALID_FORMAT');
  });

  it('rejects unknown algorithm identifiers', async () => {
    const msg = await encryptText('alg', PASS, FAST);
    await expectCode(() => parse(mutate(msg, (b) => ((b[1] = 2), b))), 'UNSUPPORTED_PARAMS');
    await expectCode(() => parse(mutate(msg, (b) => ((b[2] = 2), b))), 'UNSUPPORTED_PARAMS');
  });

  it('refuses weak (downgraded) and excessive (DoS) KDF parameters', async () => {
    const msg = await encryptText('kdf', PASS, FAST);
    const setMem = (kib: number) =>
      mutate(msg, (b) => {
        new DataView(b.buffer, b.byteOffset).setUint32(3, kib, false);
        return b;
      });
    await expectCode(() => parse(setMem(8)), 'UNSUPPORTED_PARAMS');
    await expectCode(() => parse(setMem(4 * 1024 * 1024)), 'UNSUPPORTED_PARAMS');
    await expectCode(() => parse(mutate(msg, (b) => ((b[7] = 0), b))), 'UNSUPPORTED_PARAMS');
    await expectCode(() => parse(mutate(msg, (b) => ((b[7] = 200), b))), 'UNSUPPORTED_PARAMS');
    await expectCode(() => parse(mutate(msg, (b) => ((b[8] = 0), b))), 'UNSUPPORTED_PARAMS');
    await expectCode(() => parse(mutate(msg, (b) => ((b[8] = 64), b))), 'UNSUPPORTED_PARAMS');
  });

  it('refuses to encrypt with out-of-range parameters', async () => {
    await expectCode(encryptText('x', PASS, { memoryKiB: 1024, iterations: 1, parallelism: 1 }), 'UNSUPPORTED_PARAMS');
  });

  it('enforces the size limit on both sides', async () => {
    await expectCode(encryptText('x'.repeat(1024 * 1024 + 1), PASS, FAST), 'INPUT_TOO_LARGE');
    await expectCode(() => parse('A'.repeat(4 * 1024 * 1024)), 'INPUT_TOO_LARGE');
  });
});

describe('Base64 codec', () => {
  it('round-trips all lengths and byte values', () => {
    for (let n = 0; n < 70; n++) {
      const b = new Uint8Array(n).map((_, i) => (i * 37 + n * 11) & 0xff);
      expect(base64Decode(base64Encode(b))).toEqual(b);
    }
    expect(base64Encode(unhex('fbff'))).toBe('+/8');
  });
});
