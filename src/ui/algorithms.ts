import type { AlgorithmChoice, AlgorithmId, PaddingId, PresetId } from '../crypto';

/** `short` is the name used in drop-down lists, where long names are cut off on phones. */
export const ALGORITHM_INFO: Readonly<Record<AlgorithmChoice, { name: string; short?: string; detail: string }>> = {
  random: {
    name: 'Random',
    detail: 'A different algorithm is picked at random for each message.',
  },
  'aes-256-gcm': {
    name: 'AES-256-GCM',
    detail: 'NIST standard, hardware-accelerated, built into the browser.',
  },
  'xchacha20-poly1305': {
    name: 'XChaCha20-Poly1305',
    detail: 'ChaCha20 with a 192-bit nonce, as used by libsodium.',
  },
  'chacha20-poly1305': {
    name: 'ChaCha20-Poly1305',
    detail: 'RFC 8439, used by TLS 1.3 and WireGuard.',
  },
  'aes-256-gcm-siv': {
    name: 'AES-256-GCM-SIV',
    detail: 'RFC 8452. Stays safe even if a nonce were ever repeated.',
  },
  cascade: {
    name: 'Cascade: AES-256-GCM + XChaCha20-Poly1305',
    short: 'Cascade (2 ciphers)',
    detail: 'AES-256-GCM + XChaCha20-Poly1305 with independent keys; secure if either one holds. About 21 characters larger.',
  },
};

export const PRESET_INFO: Readonly<Record<PresetId, { name: string; label: string; detail: string }>> = {
  compatible: { name: 'Compatible', label: 'Compatible — older phones', detail: 'Argon2id · 19 MiB · 2 passes.' },
  standard: { name: 'Standard', label: 'Standard — recommended', detail: 'Argon2id · 64 MiB · 3 passes · 4 lanes (RFC 9106).' },
  strong: { name: 'Strong', label: 'Strong — slower', detail: 'Argon2id · 256 MiB · 4 passes · 4 lanes. Slower; needs more memory.' },
};

export const PADDING_INFO: Readonly<Record<PaddingId, string>> = {
  exact: 'Exact size (smallest)',
  b256: 'Round up to 256 characters',
  b1024: 'Round up to 1,024 characters',
  b4096: 'Round up to 4,096 characters',
};

export function algorithmName(id: AlgorithmId): string {
  return ALGORITHM_INFO[id].name;
}

export function algorithmOptionName(id: AlgorithmChoice): string {
  return ALGORITHM_INFO[id].short ?? ALGORITHM_INFO[id].name;
}
