import { base64Decode, base64Encode } from './encoding';
import { CipherVaultError } from './errors';

/**
 * CipherVault message format, version 1.
 *
 * Text form:   Base64(envelope)      (standard alphabet, no padding, no prefix)
 *
 * The format version is the first byte of the envelope, so every v1 message
 * starts with the characters "AQEB". Messages written by CipherVault 1.0.0
 * carried a "CipherVault:v1:" text prefix; it is still accepted when reading.
 *
 * Envelope (all integers big-endian):
 *   off len  field
 *     0   1  version            = 0x01
 *     1   1  aead algorithm     = 0x01 (AES-256-GCM, 128-bit tag)
 *     2   1  kdf algorithm      = 0x01 (Argon2id, v1.3 / 0x13)
 *     3   4  kdf memory (KiB)
 *     7   1  kdf iterations
 *     8   1  kdf parallelism
 *     9  16  salt
 *    25  12  nonce
 *    37   n  ciphertext
 *  37+n  16  authentication tag
 *
 * Bytes [0, 37) are the header. The whole header is passed to AES-GCM as
 * additional authenticated data, so any change to version, algorithm ids,
 * KDF parameters, salt or nonce makes authentication fail.
 *
 * Logically this is the same payload as:
 *   { version, algorithm: "AES-256-GCM", kdf: "Argon2id", kdfParams, salt, nonce, ciphertext, tag }
 * serialized as a compact binary record instead of JSON, to keep messages short.
 */

export const FORMAT_VERSION = 1;
/** Text prefix written by CipherVault 1.0.0. Accepted on read, never written. */
export const LEGACY_PREFIX = 'CipherVault:v1:';
const LEGACY_PREFIX_RE = /^CipherVault:v(\d{1,3}):/;

export const AEAD_AES_256_GCM = 0x01;
export const KDF_ARGON2ID = 0x01;

export const SALT_BYTES = 16;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
export const KEY_BYTES = 32;
export const HEADER_BYTES = 9 + SALT_BYTES + NONCE_BYTES; // 37

/** Largest plaintext accepted, in UTF-8 bytes. */
export const MAX_PLAINTEXT_BYTES = 1024 * 1024;
/** Largest encoded message accepted (after removing whitespace). */
export const MAX_ENCODED_CHARS = LEGACY_PREFIX.length + Math.ceil(((HEADER_BYTES + MAX_PLAINTEXT_BYTES + TAG_BYTES) * 4) / 3);

export interface KdfParams {
  /** Argon2 memory cost in KiB. */
  memoryKiB: number;
  /** Argon2 time cost (passes). */
  iterations: number;
  /** Argon2 lanes. */
  parallelism: number;
}

/**
 * Bounds enforced on every message before any key derivation runs.
 * Lower bounds refuse downgraded (weak) parameters; upper bounds stop a crafted
 * message from forcing an enormous memory/time cost on the device.
 */
export const KDF_BOUNDS = {
  memoryKiB: { min: 19 * 1024, max: 1024 * 1024 }, // 19 MiB .. 1 GiB
  iterations: { min: 1, max: 10 },
  parallelism: { min: 1, max: 8 },
} as const;

export interface Envelope {
  version: number;
  aead: number;
  kdf: number;
  kdfParams: KdfParams;
  salt: Uint8Array;
  nonce: Uint8Array;
  /** ciphertext || tag */
  sealed: Uint8Array;
  /** The exact header bytes, used as AAD. */
  header: Uint8Array;
}

export function validateKdfParams(p: KdfParams): void {
  const ok = (v: number, b: { min: number; max: number }) => Number.isInteger(v) && v >= b.min && v <= b.max;
  if (
    !ok(p.memoryKiB, KDF_BOUNDS.memoryKiB) ||
    !ok(p.iterations, KDF_BOUNDS.iterations) ||
    !ok(p.parallelism, KDF_BOUNDS.parallelism) ||
    p.memoryKiB < 8 * p.parallelism // Argon2 requirement
  ) {
    throw new CipherVaultError('UNSUPPORTED_PARAMS', 'Key-derivation parameters are outside the accepted range.');
  }
}

export function buildHeader(kdfParams: KdfParams, salt: Uint8Array, nonce: Uint8Array): Uint8Array {
  validateKdfParams(kdfParams);
  if (salt.length !== SALT_BYTES || nonce.length !== NONCE_BYTES) {
    throw new CipherVaultError('INTERNAL', 'Invalid salt or nonce length.');
  }
  const h = new Uint8Array(HEADER_BYTES);
  const dv = new DataView(h.buffer);
  h[0] = FORMAT_VERSION;
  h[1] = AEAD_AES_256_GCM;
  h[2] = KDF_ARGON2ID;
  dv.setUint32(3, kdfParams.memoryKiB, false);
  h[7] = kdfParams.iterations;
  h[8] = kdfParams.parallelism;
  h.set(salt, 9);
  h.set(nonce, 9 + SALT_BYTES);
  return h;
}

export function serialize(header: Uint8Array, sealed: Uint8Array): string {
  const all = new Uint8Array(header.length + sealed.length);
  all.set(header, 0);
  all.set(sealed, header.length);
  return base64Encode(all);
}

/**
 * Parse and strictly validate a message. Never touches the passphrase and
 * never runs the KDF, so it is cheap and safe to call on any input.
 */
export function parse(text: string): Envelope {
  if (typeof text !== 'string') throw new CipherVaultError('INVALID_FORMAT', 'Message must be text.');
  // Cheap guard before doing any work on huge inputs.
  if (text.length > MAX_ENCODED_CHARS * 2) {
    throw new CipherVaultError('INPUT_TOO_LARGE', 'Encrypted message is too large.');
  }
  // Messengers and editors may wrap long lines; whitespace is never part of the encoding.
  const compact = text.replace(/\s+/g, '');
  if (compact.length > MAX_ENCODED_CHARS) {
    throw new CipherVaultError('INPUT_TOO_LARGE', 'Encrypted message is too large.');
  }

  // Optional legacy prefix ("CipherVault:v1:") from messages made by version 1.0.0.
  let body = compact;
  let prefixVersion: number | null = null;
  const m = LEGACY_PREFIX_RE.exec(compact);
  if (m) {
    prefixVersion = Number(m[1]);
    if (prefixVersion !== FORMAT_VERSION) {
      throw new CipherVaultError(
        'UNSUPPORTED_VERSION',
        `This message uses format version ${prefixVersion}, which this version of CipherVault cannot read.`,
      );
    }
    body = compact.slice(m[0].length);
  }

  const bytes = base64Decode(body);
  if (!bytes) {
    throw new CipherVaultError(
      'INVALID_FORMAT',
      'This is not a CipherVault encrypted message: it contains invalid characters or is incomplete.',
    );
  }
  if (bytes.length < HEADER_BYTES + TAG_BYTES) {
    throw new CipherVaultError('INVALID_FORMAT', 'The message is too short; it may have been cut off.');
  }
  if (bytes.length - HEADER_BYTES - TAG_BYTES > MAX_PLAINTEXT_BYTES) {
    throw new CipherVaultError('INPUT_TOO_LARGE', 'Encrypted message is too large.');
  }

  const version = bytes[0]!;
  if (prefixVersion !== null && version !== prefixVersion) {
    throw new CipherVaultError('INVALID_FORMAT', 'The message header is inconsistent.');
  }
  if (version !== FORMAT_VERSION) {
    throw new CipherVaultError(
      'INVALID_FORMAT',
      'This is not a CipherVault encrypted message, or it was made by a newer version of CipherVault.',
    );
  }
  const aead = bytes[1]!;
  const kdf = bytes[2]!;
  if (aead !== AEAD_AES_256_GCM || kdf !== KDF_ARGON2ID) {
    throw new CipherVaultError('UNSUPPORTED_PARAMS', 'The message uses an unknown algorithm.');
  }

  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const kdfParams: KdfParams = {
    memoryKiB: dv.getUint32(3, false),
    iterations: bytes[7]!,
    parallelism: bytes[8]!,
  };
  validateKdfParams(kdfParams);

  return {
    version,
    aead,
    kdf,
    kdfParams,
    salt: bytes.slice(9, 9 + SALT_BYTES),
    nonce: bytes.slice(9 + SALT_BYTES, HEADER_BYTES),
    sealed: bytes.slice(HEADER_BYTES),
    header: bytes.slice(0, HEADER_BYTES),
  };
}
