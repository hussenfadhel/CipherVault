import { CipherVaultError, isCipherVaultError } from './errors';
import {
  type Envelope,
  type KdfParams,
  MAX_PLAINTEXT_BYTES,
  NONCE_BYTES,
  SALT_BYTES,
  TAG_BYTES,
  buildHeader,
  decodeMessageText,
  parseV1Bytes,
  serialize,
} from './format';
import { argon2Raw, DEFAULT_PRESET, PRESET_IDS, PRESETS, type PresetId, subtle, wipe } from './kdf';
import { type AlgorithmId, decryptV2, encryptV2, type EncryptOptions, looksLikeV2, V2_HEADER } from './v2';

export { PRESETS, PRESET_IDS, DEFAULT_PRESET, type PresetId } from './kdf';
export { passphraseBytes, wipe } from './kdf';

export const DEFAULT_OPTIONS: Readonly<EncryptOptions> = Object.freeze({
  algorithm: 'aes-256-gcm',
  preset: DEFAULT_PRESET,
  padding: 'exact',
});

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * Encrypt text (always format v2). Every call uses a fresh random salt (so a
 * fresh key) and a fresh random nonce, so identical inputs never produce
 * identical output, and the output reveals neither the cipher nor the settings.
 */
export async function encryptText(
  plaintext: string,
  passphrase: string,
  options: Partial<EncryptOptions> = {},
): Promise<string> {
  if (typeof plaintext !== 'string') throw new CipherVaultError('INTERNAL', 'Plaintext must be text.');
  return encryptV2(plaintext, passphrase, { ...DEFAULT_OPTIONS, ...options });
}

export interface DecryptResult {
  text: string;
  format: 1 | 2;
  algorithm: AlgorithmId;
  /** Preset used; 'custom' for a v1 message whose parameters match no preset. */
  preset: PresetId | 'custom';
}

export interface DecryptOptions {
  /** Preset to try first (the user's usual setting). The others are tried after it. */
  preferredPreset?: PresetId;
  onProgress?: (step: number, of: number) => void;
}

function presetOf(p: KdfParams): PresetId | 'custom' {
  return (
    PRESET_IDS.find(
      (id) => PRESETS[id].memoryKiB === p.memoryKiB && PRESETS[id].iterations === p.iterations && PRESETS[id].parallelism === p.parallelism,
    ) ?? 'custom'
  );
}

/**
 * Decrypt a message of any supported format. Plaintext is returned only after
 * authentication succeeds; otherwise a CipherVaultError is thrown and nothing is revealed.
 */
export async function decryptText(message: string, passphrase: string, opts: DecryptOptions = {}): Promise<DecryptResult> {
  subtle();
  const { bytes, prefixVersion } = decodeMessageText(message); // strict validation before any expensive work
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new CipherVaultError('EMPTY_PASSPHRASE', 'A passphrase is required.');
  }

  // Legacy v1 (visible header). A v1-shaped message is tried as v1 first; if that
  // fails and there was no explicit v1 prefix it may be a v2 message that happens to
  // start with the same bytes, so v2 is tried as well.
  let v1: Envelope | null = null;
  try {
    v1 = parseV1Bytes(bytes, prefixVersion);
  } catch (e) {
    if (prefixVersion !== null) throw e;
  }
  if (v1) {
    try {
      const text = await decryptV1(v1, passphrase);
      return { text, format: 1, algorithm: 'aes-256-gcm', preset: presetOf(v1.kdfParams) };
    } catch (e) {
      if (prefixVersion !== null || !isCipherVaultError(e) || e.code !== 'AUTH_FAILED') throw e;
    }
  }

  if (!looksLikeV2(bytes)) {
    throw new CipherVaultError('INVALID_FORMAT', 'The message is too short; it may have been cut off.');
  }
  const first = opts.preferredPreset && PRESETS[opts.preferredPreset] ? opts.preferredPreset : DEFAULT_PRESET;
  const order = [first, ...['standard', 'compatible', 'strong'].filter((p) => p !== first)] as PresetId[];
  const r = await decryptV2(bytes, passphrase, order, opts.onProgress);
  return { text: r.text, format: 2, algorithm: r.algorithm, preset: r.preset };
}

export type MessageInfo =
  | { format: 1; bytes: number; kdfParams: KdfParams }
  | { format: 2; bytes: number };

/**
 * Validate a message without a passphrase. For v2 only the size can be checked:
 * by design nothing else is visible.
 */
export function inspectMessage(message: string): MessageInfo {
  const { bytes, prefixVersion } = decodeMessageText(message);
  try {
    const env = parseV1Bytes(bytes, prefixVersion);
    return { format: 1, bytes: bytes.length, kdfParams: { ...env.kdfParams } };
  } catch (e) {
    if (prefixVersion !== null) throw e;
  }
  if (!looksLikeV2(bytes)) {
    throw new CipherVaultError('INVALID_FORMAT', 'The message is too short; it may have been cut off.');
  }
  return { format: 2, bytes: bytes.length };
}

/** True when preset `a` is cheaper for an attacker than preset `b`. */
export function isWeakerPreset(a: PresetId | 'custom', b: PresetId): boolean {
  if (a === 'custom') return true;
  const pa = PRESETS[a];
  const pb = PRESETS[b];
  return pa.memoryKiB * pa.iterations < pb.memoryKiB * pb.iterations;
}

export { V2_HEADER };

/* ------------------------------------------------------------------ */
/* Legacy format v1 (read-only in the app; writer kept for test vectors) */
/* ------------------------------------------------------------------ */

async function v1Key(passphrase: string, salt: Uint8Array, p: KdfParams, usage: KeyUsage): Promise<CryptoKey> {
  const raw = await argon2Raw(passphrase, salt, p);
  try {
    // Non-extractable: once imported, the key bytes cannot be read back out.
    return await subtle().importKey('raw', raw as BufferSource, { name: 'AES-GCM' }, false, [usage]);
  } finally {
    wipe(raw);
  }
}

async function decryptV1(env: Envelope, passphrase: string): Promise<string> {
  const key = await v1Key(passphrase, env.salt, env.kdfParams, 'decrypt');
  let pt: Uint8Array | undefined;
  try {
    pt = new Uint8Array(
      await subtle().decrypt(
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
    throw new CipherVaultError('INVALID_FORMAT', 'The decrypted content is not valid text.');
  } finally {
    wipe(pt);
  }
}

/** Writes a format-v1 message. Test vectors only: the app never writes v1. */
export async function encryptV1WithParams(
  plaintext: string,
  passphrase: string,
  kdfParams: KdfParams,
  salt: Uint8Array,
  nonce: Uint8Array,
): Promise<string> {
  const header = buildHeader(kdfParams, salt, nonce);
  if (salt.length !== SALT_BYTES || nonce.length !== NONCE_BYTES) throw new CipherVaultError('INTERNAL', 'Bad salt or nonce.');
  const pt = encoder.encode(plaintext);
  try {
    if (pt.length > MAX_PLAINTEXT_BYTES) throw new CipherVaultError('INPUT_TOO_LARGE', 'Text is too large.');
    const key = await v1Key(passphrase, salt, kdfParams, 'encrypt');
    const sealed = new Uint8Array(
      await subtle().encrypt(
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
