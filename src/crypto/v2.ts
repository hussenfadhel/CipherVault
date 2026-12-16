import { gcmsiv } from '@noble/ciphers/aes.js';
import { chacha20poly1305, xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { base64Encode } from './encoding';
import { CipherVaultError } from './errors';
import { MAX_PLAINTEXT_BYTES, TAG_BYTES } from './format';
import { argon2Raw, equalBytes, hkdf, PRESETS, type PresetId, randomBytes, subtle, wipe } from './kdf';

/**
 * CipherVault message format, version 2 ("hidden header").
 *
 *   salt (16) ‖ nonce (24) ‖ commitment (16) ‖ AEAD ciphertext ‖ tag(s)
 *
 * Every byte is random or pseudorandom: nothing in the message says which
 * cipher, which Argon2id preset, or even which format version was used. The
 * decryptor finds them by trial:
 *
 *   for each preset P:  ikm = Argon2id(passphrase, salt, P)
 *     for each cipher A:  if HKDF(ikm, salt, "…/A/P/commit") == commitment → use A
 *
 * The commitment also makes the scheme key-committing (one message cannot be
 * valid under two different keys) and separates "wrong passphrase" from
 * "message modified". Each cipher gets its own HKDF-derived key, so one key is
 * never used with two algorithms. The 56-byte header is authenticated as AAD.
 *
 * Inner plaintext: UTF-8 text ‖ 0x80 ‖ 0x00… (ISO/IEC 7816-4 padding), so the
 * total size can be rounded up to hide the exact length.
 */

export const V2_SALT = 16;
export const V2_NONCE = 24;
export const V2_COMMIT = 16;
export const V2_HEADER = V2_SALT + V2_NONCE + V2_COMMIT; // 56
const INFO = 'CipherVault/v2';

export type AlgorithmId = 'aes-256-gcm' | 'aes-256-gcm-siv' | 'chacha20-poly1305' | 'xchacha20-poly1305' | 'cascade';
export type AlgorithmChoice = AlgorithmId | 'random';
export type PaddingId = 'exact' | 'b256' | 'b1024' | 'b4096';

interface Algorithm {
  id: AlgorithmId;
  /** Bytes added to the inner plaintext by the cipher (authentication tags). */
  overhead: number;
  /** Number of independent 32-byte keys. */
  keys: number;
  seal(keys: Uint8Array[], nonce: Uint8Array, data: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
  /** Throws if authentication fails. */
  open(keys: Uint8Array[], nonce: Uint8Array, data: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
}

async function aesGcm(mode: 'encrypt' | 'decrypt', key: Uint8Array, nonce: Uint8Array, data: Uint8Array, aad: Uint8Array) {
  const s = subtle();
  const k = await s.importKey('raw', key as BufferSource, { name: 'AES-GCM' }, false, [mode]);
  const params = { name: 'AES-GCM', iv: nonce.subarray(0, 12) as BufferSource, additionalData: aad as BufferSource, tagLength: 128 };
  return new Uint8Array(mode === 'encrypt' ? await s.encrypt(params, k, data as BufferSource) : await s.decrypt(params, k, data as BufferSource));
}

const ALGORITHMS: Readonly<Record<AlgorithmId, Algorithm>> = {
  'aes-256-gcm': {
    id: 'aes-256-gcm',
    overhead: TAG_BYTES,
    keys: 1,
    seal: async ([k], n, d, a) => aesGcm('encrypt', k!, n, d, a),
    open: async ([k], n, d, a) => aesGcm('decrypt', k!, n, d, a),
  },
  'aes-256-gcm-siv': {
    id: 'aes-256-gcm-siv',
    overhead: TAG_BYTES,
    keys: 1,
    seal: async ([k], n, d, a) => gcmsiv(k!, n.subarray(0, 12), a).encrypt(d),
    open: async ([k], n, d, a) => gcmsiv(k!, n.subarray(0, 12), a).decrypt(d),
  },
  'chacha20-poly1305': {
    id: 'chacha20-poly1305',
    overhead: TAG_BYTES,
    keys: 1,
    seal: async ([k], n, d, a) => chacha20poly1305(k!, n.subarray(0, 12), a).encrypt(d),
    open: async ([k], n, d, a) => chacha20poly1305(k!, n.subarray(0, 12), a).decrypt(d),
  },
  'xchacha20-poly1305': {
    id: 'xchacha20-poly1305',
    overhead: TAG_BYTES,
    keys: 1,
    seal: async ([k], n, d, a) => xchacha20poly1305(k!, n, a).encrypt(d),
    open: async ([k], n, d, a) => xchacha20poly1305(k!, n, a).decrypt(d),
  },
  // XChaCha20-Poly1305 inside, AES-256-GCM outside, independent keys:
  // the message stays confidential if either cipher is ever broken.
  cascade: {
    id: 'cascade',
    overhead: 2 * TAG_BYTES,
    keys: 2,
    seal: async ([k1, k2], n, d, a) => {
      const inner = xchacha20poly1305(k2!, n, a).encrypt(d);
      try {
        return await aesGcm('encrypt', k1!, n, inner, a);
      } finally {
        wipe(inner);
      }
    },
    open: async ([k1, k2], n, d, a) => {
      const inner = await aesGcm('decrypt', k1!, n, d, a);
      try {
        return xchacha20poly1305(k2!, n, a).decrypt(inner);
      } finally {
        wipe(inner);
      }
    },
  },
};

/** Trial order on decrypt. Never reorder silently: it only affects speed, not results. */
export const ALGORITHM_IDS: readonly AlgorithmId[] = [
  'aes-256-gcm',
  'xchacha20-poly1305',
  'chacha20-poly1305',
  'aes-256-gcm-siv',
  'cascade',
];

/** Binary block sizes; 192/768/3072 bytes are exactly 256/1024/4096 Base64 characters. */
const PAD_BLOCK: Readonly<Record<PaddingId, number>> = { exact: 0, b256: 192, b1024: 768, b4096: 3072 };
export const PADDING_IDS = Object.keys(PAD_BLOCK) as PaddingId[];

const MIN_MESSAGE_BYTES = V2_HEADER + 1 + TAG_BYTES; // 73

function messageBytes(plaintextBytes: number, alg: AlgorithmId, padding: PaddingId): number {
  const min = V2_HEADER + plaintextBytes + 1 + ALGORITHMS[alg].overhead;
  const block = PAD_BLOCK[padding];
  return block ? Math.ceil(min / block) * block : min;
}

/** Exact length, in characters, of the message that encryption will produce. */
export function encryptedLength(plaintextBytes: number, alg: AlgorithmId, padding: PaddingId): number {
  return Math.ceil((messageBytes(plaintextBytes, alg, padding) * 4) / 3);
}

export function pickRandomAlgorithm(): AlgorithmId {
  const n = ALGORITHM_IDS.length;
  const limit = Math.floor(0x1_0000_0000 / n) * n; // rejection sampling: no modulo bias
  const buf = new Uint32Array(1);
  do globalThis.crypto.getRandomValues(buf);
  while (buf[0]! >= limit);
  return ALGORITHM_IDS[buf[0]! % n]!;
}

const info = (alg: AlgorithmId, preset: PresetId, purpose: string) => `${INFO}/${alg}/${preset}/${purpose}`;

async function deriveKeys(ikm: Uint8Array, salt: Uint8Array, alg: AlgorithmId, preset: PresetId): Promise<Uint8Array[]> {
  const out: Uint8Array[] = [];
  for (let i = 0; i < ALGORITHMS[alg].keys; i++) out.push(await hkdf(ikm, salt, info(alg, preset, `key${i + 1}`), 32));
  return out;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/** Low-level v2 encrypt with caller-supplied salt and nonce. Exposed for test vectors only. */
export async function encryptV2WithParams(
  plaintext: string,
  passphrase: string,
  alg: AlgorithmId,
  preset: PresetId,
  padding: PaddingId,
  salt: Uint8Array,
  nonce: Uint8Array,
): Promise<string> {
  if (!ALGORITHMS[alg] || !PRESETS[preset] || !(padding in PAD_BLOCK)) {
    throw new CipherVaultError('UNSUPPORTED_PARAMS', 'Unknown encryption option.');
  }
  if (salt.length !== V2_SALT || nonce.length !== V2_NONCE) throw new CipherVaultError('INTERNAL', 'Bad salt or nonce.');

  const pt = encoder.encode(plaintext);
  let inner: Uint8Array | undefined;
  let ikm: Uint8Array | undefined;
  let keys: Uint8Array[] = [];
  try {
    if (pt.length > MAX_PLAINTEXT_BYTES) {
      throw new CipherVaultError('INPUT_TOO_LARGE', `Text is too large (max ${MAX_PLAINTEXT_BYTES / 1024} KiB).`);
    }
    const total = messageBytes(pt.length, alg, padding);
    inner = new Uint8Array(total - V2_HEADER - ALGORITHMS[alg].overhead); // zero-filled
    inner.set(pt);
    inner[pt.length] = 0x80;

    ikm = await argon2Raw(passphrase, salt, PRESETS[preset]);
    const commit = await hkdf(ikm, salt, info(alg, preset, 'commit'), V2_COMMIT);
    keys = await deriveKeys(ikm, salt, alg, preset);

    const header = new Uint8Array(V2_HEADER);
    header.set(salt, 0);
    header.set(nonce, V2_SALT);
    header.set(commit, V2_SALT + V2_NONCE);
    const body = await ALGORITHMS[alg].seal(keys, nonce, inner, header);

    const all = new Uint8Array(V2_HEADER + body.length);
    all.set(header, 0);
    all.set(body, V2_HEADER);
    if (all.length !== total) throw new CipherVaultError('INTERNAL', 'Unexpected output length.');
    return base64Encode(all);
  } finally {
    wipe(pt, inner, ikm, ...keys);
  }
}

export interface EncryptOptions {
  algorithm: AlgorithmChoice;
  preset: PresetId;
  padding: PaddingId;
}

export async function encryptV2(plaintext: string, passphrase: string, o: EncryptOptions): Promise<string> {
  subtle(); // fail early, before generating anything
  const alg = o.algorithm === 'random' ? pickRandomAlgorithm() : o.algorithm;
  return encryptV2WithParams(plaintext, passphrase, alg, o.preset, o.padding, randomBytes(V2_SALT), randomBytes(V2_NONCE));
}

export function looksLikeV2(bytes: Uint8Array): boolean {
  return bytes.length >= MIN_MESSAGE_BYTES;
}

export interface V2Result {
  text: string;
  algorithm: AlgorithmId;
  preset: PresetId;
}

/**
 * Decrypt a v2 message. Presets are tried in the given order (each costs one
 * Argon2id run); ciphers are identified by the commitment, without decrypting.
 */
export async function decryptV2(
  bytes: Uint8Array,
  passphrase: string,
  presetOrder: readonly PresetId[],
  onProgress?: (step: number, of: number) => void,
): Promise<V2Result> {
  if (!looksLikeV2(bytes)) {
    throw new CipherVaultError('INVALID_FORMAT', 'The message is too short; it may have been cut off.');
  }
  const salt = bytes.subarray(0, V2_SALT);
  const nonce = bytes.subarray(V2_SALT, V2_SALT + V2_NONCE);
  const commit = bytes.subarray(V2_SALT + V2_NONCE, V2_HEADER);
  const header = bytes.subarray(0, V2_HEADER);
  const body = bytes.subarray(V2_HEADER);

  for (let i = 0; i < presetOrder.length; i++) {
    const preset = presetOrder[i]!;
    onProgress?.(i + 1, presetOrder.length);
    const ikm = await argon2Raw(passphrase, salt, PRESETS[preset]);
    try {
      for (const alg of ALGORITHM_IDS) {
        const candidate = await hkdf(ikm, salt, info(alg, preset, 'commit'), V2_COMMIT);
        if (!equalBytes(candidate, commit)) continue;

        // The passphrase is verified. From here, any failure means the message was altered.
        const keys = await deriveKeys(ikm, salt, alg, preset);
        let inner: Uint8Array;
        try {
          inner = await ALGORITHMS[alg].open(keys, nonce, body, header);
        } catch {
          throw new CipherVaultError(
            'TAMPERED',
            'The passphrase is correct, but the message was changed or damaged after it was encrypted.',
          );
        } finally {
          wipe(...keys);
        }
        try {
          let end = inner.length - 1;
          while (end >= 0 && inner[end] === 0) end--;
          if (end < 0 || inner[end] !== 0x80) throw new CipherVaultError('TAMPERED', 'The message content is malformed.');
          let text: string;
          try {
            text = decoder.decode(inner.subarray(0, end));
          } catch {
            throw new CipherVaultError('INVALID_FORMAT', 'The decrypted content is not valid text.');
          }
          return { text, algorithm: alg, preset };
        } finally {
          wipe(inner);
        }
      }
    } finally {
      wipe(ikm);
    }
  }
  throw new CipherVaultError(
    'AUTH_FAILED',
    'Decryption failed. The passphrase is wrong, or this is not a CipherVault message.',
  );
}
