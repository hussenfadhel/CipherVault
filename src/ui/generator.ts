import { wordlist } from '@scure/bip39/wordlists/english.js';

/** Words in a generated passphrase: 7 × 11 bits = 77 bits of entropy. */
export const GENERATED_WORDS = 7;

/**
 * Random passphrase of words from the 2,048-word BIP-39 English list, chosen
 * with the CSPRNG. 2,048 = 2^11, so masking 11 bits gives a uniform choice.
 */
export function generatePassphrase(words = GENERATED_WORDS): string {
  if (wordlist.length !== 2048) throw new Error('Unexpected word list');
  const r = new Uint16Array(words);
  globalThis.crypto.getRandomValues(r);
  const out = Array.from(r, (v) => wordlist[v & 0x7ff]!);
  r.fill(0);
  return out.join('-');
}
