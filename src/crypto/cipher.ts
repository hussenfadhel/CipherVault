import { argon2id } from 'hash-wasm';
import { CipherVaultError, isCipherVaultError } from './errors';
import {
  type Envelope,
  type KdfParams,
  KEY_BYTES,
  MAX_PLAINTEXT_BYTES,
  NONCE_BYTES,
  SALT_BYTES,
  TAG_BYTES,
  buildHeader,
  parse,
  serialize,
  validateKdfParams,
} from './format';

export type PresetId = 'compatible' | 'standard' | 'strong';

/**
 * Argon2id cost presets. Parameters are stored in each message, so changing a
 * preset never breaks old messages.
 *  - compatible: OWASP minimum (m=19 MiB, t=2, p=1), for low-memory devices.
 *  - standard:   RFC 9106 §4 second recommended option (m=64 MiB, t=3, p=4).
 *  - strong:     m=256 MiB, t=4, p=4.
 */
export const PRESETS: Readonly<Record<PresetId, Readonly<KdfParams>>> = Object.freeze({
  compatible: Object.freeze({ memoryKiB: 19 * 1024, iterations: 2, parallelism: 1 }),
  standard: Object.freeze({ memoryKiB: 64 * 1024, iterations: 3, parallelism: 4 }),
  strong: Object.freeze({ memoryKiB: 256 * 1024, iterations: 4, parallelism: 4 }),
});

export const DEFAULT_PRESET: PresetId = 'standard';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function subtle(): SubtleCrypto {
  const s = globalThis.crypto?.subtle;
  if (!s || typeof globalThis.crypto.getRandomValues !== 'function') {
    throw new CipherVaultError(
      'CRYPTO_UNAVAILABLE',
      'Secure cryptography is not available here. Open CipherVault over HTTPS or as an installed app.',
    );
  }
  return s;
}

function randomBytes(n: number): Uint8Array {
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

async function deriveKey(passphrase: string, salt: Uint8Array, p: KdfParams, usage: KeyUsage): Promise<CryptoKey> {
  validateKdfParams(p);
  const pw = passphraseBytes(passphrase);
  let raw: Uint8Array | undefined;
  try {
    raw = await argon2id({
      password: pw,
      salt,
      memorySize: p.memoryKiB,
      iterations: p.iterations,
      parallelism: p.parallelism,
      hashLength: KEY_BYTES,
      outputType: 'binary',
    });
    // Non-extractable: once imported, the key bytes cannot be read back out.
    return await subtle().importKey('raw', raw as BufferSource, { name: 'AES-GCM' }, false, [usage]);
  } catch (e) {
    if (isCipherVaultError(e)) throw e;
    throw new CipherVaultError('INTERNAL', 'Key derivation failed. The device may not have enough memory.');
  } finally {
    wipe(pw, raw);
  }
}

/** Low-level encrypt with caller-supplied salt/nonce. Exposed for test vectors only. */
export async function encryptWithParams(
  plaintext: string,
  passphrase: string,
  kdfParams: KdfParams,
  salt: Uint8Array,
  nonce: Uint8Array,
): Promise<string> {
  if (typeof plaintext !== 'string') throw new CipherVaultError('INTERNAL', 'Plaintext must be text.');
  const s = subtle();
  const header = buildHeader(kdfParams, salt, nonce);
  const pt = encoder.encode(plaintext);
  try {
    if (pt.length > MAX_PLAINTEXT_BYTES) {
      throw new CipherVaultError('INPUT_TOO_LARGE', `Text is too large (max ${MAX_PLAINTEXT_BYTES / 1024} KiB).`);
    }
    const key = await deriveKey(passphrase, salt, kdfParams, 'encrypt');
    const sealed = new Uint8Array(
      await s.encrypt(
        { name: 'AES-GCM', iv: nonce as BufferSource, additionalData: header as BufferSource, tagLength: TAG_BYTES * 8 },
        key,
        pt as BufferSource,
      ),
    );
    return serialize(header, sealed);
  } finally {
    wipe(pt);
  }
}

/**
 * Encrypt text. Every call uses a fresh random salt (so a fresh key) and a
 * fresh random nonce, so identical inputs never produce identical output.
 */
export async function encryptText(
  plaintext: string,
  passphrase: string,
  kdfParams: KdfParams = PRESETS[DEFAULT_PRESET],
): Promise<string> {
  subtle(); // fail early, before generating anything
  return encryptWithParams(plaintext, passphrase, kdfParams, randomBytes(SALT_BYTES), randomBytes(NONCE_BYTES));
}

/**
 * Decrypt a message. The plaintext is returned only if the authentication tag
 * verifies; otherwise AUTH_FAILED is thrown and nothing is revealed.
 */
export async function decryptText(message: string, passphrase: string): Promise<string> {
  const s = subtle();
  const env: Envelope = parse(message); // strict validation before any expensive work
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new CipherVaultError('EMPTY_PASSPHRASE', 'A passphrase is required.');
  }
  const key = await deriveKey(passphrase, env.salt, env.kdfParams, 'decrypt');

  let pt: Uint8Array | undefined;
  try {
    pt = new Uint8Array(
      await s.decrypt(
        { name: 'AES-GCM', iv: env.nonce as BufferSource, additionalData: env.header as BufferSource, tagLength: TAG_BYTES * 8 },
        key,
        env.sealed as BufferSource,
      ),
    );
  } catch {
    throw new CipherVaultError(
      'AUTH_FAILED',
      'Decryption failed. The passphrase is wrong, or the message was changed or damaged.',
    );
  }
  try {
    return decoder.decode(pt);
  } catch {
    // Authenticated but not UTF-8: only possible if someone encrypted non-text with the right key.
    throw new CipherVaultError('INVALID_FORMAT', 'The decrypted content is not valid text.');
  } finally {
    wipe(pt);
  }
}

export interface MessageInfo {
  version: number;
  algorithm: 'AES-256-GCM';
  kdf: 'Argon2id';
  kdfParams: KdfParams;
  saltBytes: number;
  nonceBytes: number;
  ciphertextBytes: number;
  tagBytes: number;
}

/** Validate a message and describe it, without a passphrase. */
export function inspectMessage(message: string): MessageInfo {
  const env = parse(message);
  return {
    version: env.version,
    algorithm: 'AES-256-GCM',
    kdf: 'Argon2id',
    kdfParams: { ...env.kdfParams },
    saltBytes: env.salt.length,
    nonceBytes: env.nonce.length,
    ciphertextBytes: env.sealed.length - TAG_BYTES,
    tagBytes: TAG_BYTES,
  };
}

/** True when a message's KDF cost is below the given preset (suggest re-encrypting). */
export function isWeakerThan(p: KdfParams, ref: KdfParams): boolean {
  return p.memoryKiB < ref.memoryKiB || p.memoryKiB * p.iterations < ref.memoryKiB * ref.iterations;
}
