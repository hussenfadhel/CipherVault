import { argon2id } from 'hash-wasm';
import { describe, expect, it } from 'vitest';
import { decryptText, encryptText, encryptV1WithParams, inspectMessage, PRESETS } from '../src/crypto/cipher';
import { base64Decode, base64Encode } from '../src/crypto/encoding';
import { CipherVaultError, type ErrorCode } from '../src/crypto/errors';
import { LEGACY_PREFIX, parse } from '../src/crypto/format';
import {
  ALGORITHM_IDS,
  type AlgorithmId,
  encryptedLength,
  encryptV2WithParams,
  PADDING_IDS,
  pickRandomAlgorithm,
  V2_HEADER,
} from '../src/crypto/v2';

// Tests use the cheapest accepted preset to stay fast; the code path is identical.
const FAST = { preset: 'compatible' } as const;
const PASS = 'correct horse battery staple';
const utf8 = new TextEncoder();

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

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
const flip = (pos: number) => (b: Uint8Array) => {
  const c = b.slice();
  c[pos < 0 ? c.length + pos : pos]! ^= 0x01;
  return c;
};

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

  it('noble ChaCha20-Poly1305 agrees with Node/OpenSSL', async () => {
    const { chacha20poly1305 } = await import('@noble/ciphers/chacha.js');
    const { createCipheriv } = await import('node:crypto');
    const key = new Uint8Array(32).map((_, i) => i * 7);
    const nonce = new Uint8Array(12).map((_, i) => 200 - i);
    const aad = utf8.encode('header');
    const pt = utf8.encode('The quick brown fox jumps over the lazy dog');
    const c = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
    c.setAAD(aad, { plaintextLength: pt.length });
    const ref = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
    expect(hex(chacha20poly1305(key, nonce, aad).encrypt(pt))).toBe(ref.toString('hex'));
  });
});

/* ------------------------------------------------------------------ */

describe('format v2: frozen vectors (must decrypt forever)', () => {
  // salt = 00..0f, nonce = 40..57, preset "compatible", padding "exact".
  // Independently verified with tools/reference_decrypt.py (OpenSSL + libsodium + argon2-cffi).
  const TEXT = 'CipherVault v2 vector — مرحبا 🔐';
  const VECTORS: Record<AlgorithmId, string> = {
    'aes-256-gcm':
      'AAECAwQFBgcICQoLDA0OD0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV18XZytuyDhBRG5IvcDqrFHZdaUgh3f+rk2IPF1eLNai739R2g765t6QcV0heUNum05Vz8EHWsZuqpJlc1g9aPocPkJzjS6fb9ND',
    'xchacha20-poly1305':
      'AAECAwQFBgcICQoLDA0OD0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV42Ib0Od4Z2x06dUDUKhJbQ9vbNz+oiSyd/48avvJ3ADbXpugKxC9bN///5cyc6o0gg/JqPWl28iuGbl5mVKTra6EdOi+ruISAWt',
    'chacha20-poly1305':
      'AAECAwQFBgcICQoLDA0OD0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV6k256E1uC/deOi1tqUrXFXE4+uK9Evy4x19ZQScnOlcKkiMitQgj34XEpL96h0GfseVt602QshEt/nfyUH3HMmOUAnYCCtjI/yQ',
    'aes-256-gcm-siv':
      'AAECAwQFBgcICQoLDA0OD0BBQkNERUZHSElKS0xNTk9QUVJTVFVWVy3Nc7D3ZJbcf/vB7+qbsNCgv4x5CAxNH9eAHBbITpSoB6zihElrOP7ovOfYmv9X/ufIMhpANX0ph4ROMYwp0+x0LGGKEwqm7xOy',
    cascade:
      'AAECAwQFBgcICQoLDA0OD0BBQkNERUZHSElKS0xNTk9QUVJTVFVWVwUB1MZh+v0RMsZp1NfxAEUWGsvWeH8muZBC+lll2rFALzLeTo64UEKq1EZmCy2KWw84wyyd0YLO3V8ReaFshilTUbgBf2IdNQwxfR4yIr64/QjnTQHQ3rwkug',
  };
  const PADDED =
    'AAECAwQFBgcICQoLDA0OD0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV42Ib0Od4Z2x06dUDUKhJbQOtad/+p5EqKqUhYuZFVB1CBka795iFzPr3yfZEX9wf9CX/gT2Z/C2KOa0as+UenAvyoUbPa4hjEOZs5BWCc19MyWpyY342DFbarNpD5d4q0yTAifSO3Zlr14bWlmHacebKdKE3MEgLGQzAysNJtNhJ76RySwFq6f4qJQFPz1lENj/YmE23Qyp';
  const salt = new Uint8Array(16).map((_, i) => i);
  const nonce = new Uint8Array(24).map((_, i) => 0x40 + i);

  for (const alg of ALGORITHM_IDS) {
    it(`${alg}: decrypts and is detected automatically`, async () => {
      const r = await decryptText(VECTORS[alg], PASS, { preferredPreset: 'compatible' });
      expect(r).toEqual({ text: TEXT, format: 2, algorithm: alg, preset: 'compatible' });
    });
    it(`${alg}: re-encrypts byte for byte`, async () => {
      expect(await encryptV2WithParams(TEXT, PASS, alg, 'compatible', 'exact', salt, nonce)).toBe(VECTORS[alg]);
    });
  }

  it('padded vector decrypts and is exactly 256 characters', async () => {
    expect(PADDED.length).toBe(256);
    expect((await decryptText(PADDED, PASS)).text).toBe('padded');
  });
});

describe('format v2: nothing about the algorithm is visible', () => {
  it('produces a uniformly sized output for every algorithm when padded', async () => {
    const lengths = new Set<number>();
    for (const alg of ALGORITHM_IDS) {
      lengths.add((await encryptText('same text', PASS, { ...FAST, algorithm: alg, padding: 'b256' })).length);
    }
    expect([...lengths]).toEqual([256]);
  });

  it('has no fixed prefix or header bytes', async () => {
    const starts = new Set<string>();
    for (let i = 0; i < 6; i++) starts.add((await encryptText('x', PASS, FAST)).slice(0, 6));
    expect(starts.size).toBe(6);
  });

  it('inspect reveals only the size', async () => {
    const msg = await encryptText('secret', PASS, { ...FAST, algorithm: 'cascade' });
    expect(inspectMessage(msg)).toEqual({ format: 2, bytes: base64Decode(msg)!.length });
  });

  it('identical inputs never give identical output', async () => {
    const a = await encryptText('same', PASS, FAST);
    const b = await encryptText('same', PASS, FAST);
    expect(a).not.toBe(b);
    expect(a.slice(0, 22)).not.toBe(b.slice(0, 22)); // salt differs
  });

  it('random choice covers every algorithm and is detected on decrypt', async () => {
    const seen = new Set<string>();
    for (let i = 0; i < 400 && seen.size < ALGORITHM_IDS.length; i++) seen.add(pickRandomAlgorithm());
    expect(seen.size).toBe(ALGORITHM_IDS.length);
    const msg = await encryptText('random', PASS, { ...FAST, algorithm: 'random' });
    expect((await decryptText(msg, PASS)).text).toBe('random');
  });

  it('finds the preset by trial, whatever the preferred order', async () => {
    const msg = await encryptText('preset', PASS, { preset: 'compatible' });
    const r = await decryptText(msg, PASS, { preferredPreset: 'standard' });
    expect(r.preset).toBe('compatible');
  });
});

describe('round trip', () => {
  const samples = ['hello', '', 'Arabic: السلام عليكم — emoji: 👩‍💻🔐 — CJK: 秘密', 'line1\nline2\r\n\ttabbed  ', 'x'.repeat(200_000)];
  for (const s of samples) {
    it(`preserves ${JSON.stringify(s.slice(0, 24))}${s.length > 24 ? '…' : ''}`, async () => {
      for (const algorithm of ['aes-256-gcm', 'cascade'] as const) {
        const msg = await encryptText(s, PASS, { ...FAST, algorithm });
        expect((await decryptText(msg, PASS)).text).toBe(s);
      }
    });
  }

  it('text ending in NUL characters survives padding removal', async () => {
    const s = 'ends with\u0000\u0000';
    expect((await decryptText(await encryptText(s, PASS, { ...FAST, padding: 'b1024' }), PASS)).text).toBe(s);
  });

  it('standard preset is the default', async () => {
    const msg = await encryptText('default', PASS);
    expect(await decryptText(msg, PASS)).toMatchObject({ preset: 'standard', algorithm: 'aes-256-gcm' });
  });

  it('strong preset round-trips', async () => {
    const msg = await encryptText('strong', PASS, { preset: 'strong', algorithm: 'xchacha20-poly1305' });
    expect(await decryptText(msg, PASS, { preferredPreset: 'strong' })).toMatchObject({ text: 'strong', preset: 'strong' });
  });

  it('survives line wrapping and surrounding whitespace from messengers', async () => {
    const msg = await encryptText('wrapped', PASS, FAST);
    expect((await decryptText('  \n' + msg.replace(/(.{20})/g, '$1\n') + '\n ', PASS)).text).toBe('wrapped');
  });

  it('treats NFC and NFD forms of a passphrase as the same passphrase', async () => {
    const p = 'café-über-ñandú';
    const msg = await encryptText('accents', p.normalize('NFC'), FAST);
    expect((await decryptText(msg, p.normalize('NFD'))).text).toBe('accents');
  });

  it('output uses no characters that messengers treat as formatting', async () => {
    expect(await encryptText('a'.repeat(5000), PASS, FAST)).toMatch(/^[A-Za-z0-9+/]+$/);
  });
});

describe('size: encryptedLength() predicts the real output exactly', () => {
  for (const alg of ALGORITHM_IDS) {
    it(alg, async () => {
      for (const padding of PADDING_IDS) {
        for (const text of ['', 'abc', 'مرحبا'.repeat(40)]) {
          const msg = await encryptText(text, PASS, { ...FAST, algorithm: alg, padding });
          expect(msg.length, `${padding} ${text.length}`).toBe(encryptedLength(utf8.encode(text).length, alg, padding));
          if (padding !== 'exact') expect(msg.length % { b256: 256, b1024: 1024, b4096: 4096 }[padding]).toBe(0);
        }
      }
    });
  }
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

  for (const alg of ALGORITHM_IDS) {
    it(`${alg}: with the right passphrase, any change to nonce, ciphertext or tag is TAMPERED`, async () => {
      const msg = await encryptText('integrity matters', PASS, { ...FAST, algorithm: alg });
      for (const pos of [16, 39, V2_HEADER, V2_HEADER + 3, -1, -17]) {
        await expectCode(decryptText(mutate(msg, flip(pos)), PASS), 'TAMPERED');
      }
    });
  }

  it('a changed salt or commitment looks like a wrong passphrase', async () => {
    const msg = await encryptText('x', PASS, FAST);
    await expectCode(decryptText(mutate(msg, flip(0)), PASS), 'AUTH_FAILED');
    await expectCode(decryptText(mutate(msg, flip(45)), PASS), 'AUTH_FAILED');
  });

  it('detects truncation and appended data', async () => {
    const msg = await encryptText('length', PASS, FAST);
    await expectCode(decryptText(mutate(msg, (b) => b.slice(0, -1)), PASS), 'TAMPERED');
    await expectCode(
      decryptText(
        mutate(msg, (b) => {
          const c = new Uint8Array(b.length + 1);
          c.set(b);
          return c;
        }),
        PASS,
      ),
      'TAMPERED',
    );
  });
});

describe('strict payload validation (no key derivation is attempted)', () => {
  it('rejects text that is not a CipherVault message', async () => {
    await expectCode(decryptText('hello world', PASS), 'INVALID_FORMAT');
    await expectCode(decryptText('Hello, how are you?', PASS), 'INVALID_FORMAT');
    await expectCode(decryptText('ciphervault:v1:AAAA', PASS), 'INVALID_FORMAT');
    await expectCode(decryptText('', PASS), 'INVALID_FORMAT');
  });

  it('rejects messages too short to be v2', async () => {
    await expectCode(decryptText(base64Encode(new Uint8Array(72).fill(7)), PASS), 'INVALID_FORMAT');
    await expectCode(() => inspectMessage(base64Encode(new Uint8Array(40))), 'INVALID_FORMAT');
  });

  it('rejects unknown future versions named by a prefix', async () => {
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

  it('enforces the size limit on both sides', async () => {
    await expectCode(encryptText('x'.repeat(1024 * 1024 + 1), PASS, FAST), 'INPUT_TOO_LARGE');
    await expectCode(() => inspectMessage('A'.repeat(4 * 1024 * 1024)), 'INPUT_TOO_LARGE');
  });

  it('rejects unknown encryption options', async () => {
    await expectCode(encryptText('x', PASS, { algorithm: 'rot13' as AlgorithmId, preset: 'compatible' }), 'UNSUPPORTED_PARAMS');
  });
});

/* ------------------------------------------------------------------ */

describe('legacy format v1 (read-only)', () => {
  const GOLDEN =
    'AQEBAABMAAIBAAECAwQFBgcICQoLDA0OD6ChoqOkpaanqKmqqyTQ5BVorYzWF+eg+ZtRKlamXpCHSMEiarM3ZyHmzJ5jqptP88IPe+8SWtvanMqbJYnzVAbSvvep2hopt3E6iX8';
  const GOLDEN_LEGACY = 'CipherVault:v1:' + GOLDEN; // as written by CipherVault 1.0.0
  const GOLDEN_TEXT = 'CipherVault golden vector v1 — مرحبا 🔐';

  it('decrypts the committed v1 vector, with and without the 1.0.0 prefix', async () => {
    expect(await decryptText(GOLDEN, PASS)).toEqual({ text: GOLDEN_TEXT, format: 1, algorithm: 'aes-256-gcm', preset: 'compatible' });
    expect((await decryptText(GOLDEN_LEGACY, PASS)).text).toBe(GOLDEN_TEXT);
    expect((await decryptText('  ' + GOLDEN_LEGACY.replace(/(.{30})/g, '$1\n'), PASS)).text).toBe(GOLDEN_TEXT);
  });

  it('the v1 writer still reproduces the vector byte for byte', async () => {
    const salt = new Uint8Array(16).map((_, i) => i);
    const nonce = new Uint8Array(12).map((_, i) => 0xa0 + i);
    expect(await encryptV1WithParams(GOLDEN_TEXT, PASS, PRESETS.compatible, salt, nonce)).toBe(GOLDEN);
  });

  it('inspect shows v1 parameters (they were visible in that format)', () => {
    expect(inspectMessage(GOLDEN)).toMatchObject({ format: 1, kdfParams: { memoryKiB: 19456, iterations: 2, parallelism: 1 } });
  });

  it('wrong passphrase on v1 is AUTH_FAILED; tampering is detected', async () => {
    await expectCode(decryptText(GOLDEN, 'nope'), 'AUTH_FAILED');
    await expectCode(decryptText(mutate(GOLDEN, flip(-1)), PASS), 'AUTH_FAILED');
    await expectCode(decryptText(LEGACY_PREFIX + mutate(GOLDEN, flip(-1)), PASS), 'AUTH_FAILED');
  });

  it('refuses weak or excessive v1 KDF parameters before deriving a key', () => {
    const setMem = (kib: number) =>
      mutate(GOLDEN, (b) => {
        new DataView(b.buffer, b.byteOffset).setUint32(3, kib, false);
        return b;
      });
    // Without a prefix such a message is no longer v1-shaped; with the prefix it must be rejected.
    expect(() => parse(LEGACY_PREFIX + setMem(8))).toThrow(CipherVaultError);
    expect(() => parse(LEGACY_PREFIX + setMem(4 * 1024 * 1024))).toThrow(CipherVaultError);
    expect(() => parse(LEGACY_PREFIX + mutate(GOLDEN, (b) => ((b[7] = 0), b)))).toThrow(CipherVaultError);
  });
});

describe('Base64 codec', () => {
  it('round-trips all lengths and byte values', () => {
    for (let n = 0; n < 70; n++) {
      const b = new Uint8Array(n).map((_, i) => (i * 37 + n * 11) & 0xff);
      expect(base64Decode(base64Encode(b))).toEqual(b);
    }
    expect(base64Encode(new Uint8Array([0xfb, 0xff]))).toBe('+/8');
  });
});
