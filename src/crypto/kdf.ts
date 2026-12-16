import { argon2id } from 'hash-wasm';
import { CipherVaultError, isCipherVaultError } from './errors';
import { type KdfParams, KEY_BYTES, validateKdfParams } from './format';

export type PresetId = 'compatible' | 'standard' | 'strong';

/**
 * Argon2id cost presets.
 *  - compatible: OWASP minimum (m=19 MiB, t=2, p=1), for low-memory devices.
 *  - standard:   RFC 9106 §4 second recommended option (m=64 MiB, t=3, p=4).
 *  - strong:     m=256 MiB, t=4, p=4.
 * Format v2 does not record the preset in the message; it is found by trial on decrypt,
 * so these values are frozen: changing one would make its messages undecryptable.
 */
export const PRESETS: Readonly<Record<PresetId, Readonly<KdfParams>>> = Object.freeze({
  compatible: Object.freeze({ memoryKiB: 19 * 1024, iterations: 2, parallelism: 1 }),
  standard: Object.freeze({ memoryKiB: 64 * 1024, iterations: 3, parallelism: 4 }),
  strong: Object.freeze({ memoryKiB: 256 * 1024, iterations: 4, parallelism: 4 }),
});

export const PRESET_IDS = Object.keys(PRESETS) as PresetId[];
export const DEFAULT_PRESET: PresetId = 'standard';

const encoder = new TextEncoder();

export function subtle(): SubtleCrypto {
  const s = globalThis.crypto?.subtle;
  if (!s || typeof globalThis.crypto.getRandomValues !== 'function') {
    throw new CipherVaultError(
      'CRYPTO_UNAVAILABLE',
      'Secure cryptography is not available here. Open CipherVault over HTTPS or as an installed app.',
    );
  }
  return s;
}

export function randomBytes(n: number): Uint8Array {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}

/** Best-effort overwrite. JavaScript cannot guarantee no other copies exist. */
export function wipe(...arrays: (Uint8Array | undefined | null)[]): void {
  for (const a of arrays) a?.fill(0);
}

/**
 * Passphrases are normalized to Unicode NFC so the same visible passphrase
 * yields the same key on every platform/keyboard (e.g. macOS may produce NFD).
 * They are not trimmed: every character counts.
 */
export function passphraseBytes(passphrase: string): Uint8Array {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new CipherVaultError('EMPTY_PASSPHRASE', 'A passphrase is required.');
  }
  return encoder.encode(passphrase.normalize('NFC'));
}

/** Argon2id(passphrase, salt) → 32 raw bytes. The caller must wipe the result. */
export async function argon2Raw(passphrase: string, salt: Uint8Array, p: KdfParams): Promise<Uint8Array> {
  validateKdfParams(p);
  const pw = passphraseBytes(passphrase);
  try {
    return await argon2id({
      password: pw,
      salt,
      memorySize: p.memoryKiB,
      iterations: p.iterations,
      parallelism: p.parallelism,
      hashLength: KEY_BYTES,
      outputType: 'binary',
    });
  } catch (e) {
    if (isCipherVaultError(e)) throw e;
    throw new CipherVaultError('INTERNAL', 'Key derivation failed. The device may not have enough memory.');
  } finally {
    wipe(pw);
  }
}

/** HKDF-SHA-256 (RFC 5869) via Web Crypto. */
export async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: string, length: number): Promise<Uint8Array> {
  const s = subtle();
  const key = await s.importKey('raw', ikm as BufferSource, 'HKDF', false, ['deriveBits']);
  const bits = await s.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: encoder.encode(info) as BufferSource },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}

/** Comparison whose duration does not depend on where the inputs differ. */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}
