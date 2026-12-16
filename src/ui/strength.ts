/**
 * A deliberately conservative passphrase-strength *estimate*. It cannot know
 * how an attacker guesses, so it under-counts: passphrases made of words are
 * scored per word rather than per character, and common patterns are penalized.
 */

export type StrengthLevel = 0 | 1 | 2 | 3 | 4;

export interface Strength {
  level: StrengthLevel; // 0 empty, 1 weak, 2 fair, 3 strong, 4 very strong
  label: string;
  bits: number;
  hint: string;
}

export const MIN_LENGTH = 8;
export const ACCEPTABLE_LEVEL: StrengthLevel = 2;

const COMMON = [
  'password', 'passw0rd', 'qwerty', 'azerty', '123456', '12345678', '123456789', 'letmein', 'welcome',
  'admin', 'iloveyou', 'monkey', 'dragon', 'football', 'baseball', 'master', 'sunshine', 'princess',
  'abc123', '111111', '000000', 'secret', 'ciphervault', 'trustno1', 'login', 'starwars', 'whatever',
];

function charsetBits(s: string): number {
  let pool = 0;
  if (/[a-z]/.test(s)) pool += 26;
  if (/[A-Z]/.test(s)) pool += 26;
  if (/[0-9]/.test(s)) pool += 10;
  if (/[ !"#$%&'()*+,\-./:;<=>?@[\\\]^_`{|}~]/.test(s)) pool += 33;
  if (/[^\x00-\x7f]/.test(s)) pool += 100; // non-ASCII scripts (Arabic, CJK, accents, emoji…)
  if (pool === 0) return 0;
  const chars = Array.from(s);
  // Collapse runs ("aaaa" counts as ~1 char) and straight sequences ("abcd", "1234").
  let effective = 0;
  for (let i = 0; i < chars.length; i++) {
    const prev = chars[i - 1]?.codePointAt(0);
    const cur = chars[i]!.codePointAt(0)!;
    if (prev !== undefined && (cur === prev || Math.abs(cur - prev) === 1)) effective += 0.25;
    else effective += 1;
  }
  return effective * Math.log2(pool);
}

export function estimateStrength(pass: string): Strength {
  if (!pass) return { level: 0, label: '', bits: 0, hint: '' };
  const len = Array.from(pass).length;
  let bits = charsetBits(pass);

  // Word-based passphrases: assume each word comes from a ~2,000-word vocabulary (11 bits).
  const words = pass.split(/[\s\-_.,]+/).filter((w) => w.length > 0);
  if (words.length >= 3) {
    const extra = /[0-9]/.test(pass) ? 3 : 0;
    bits = Math.min(bits, words.length * 11 + extra);
  }

  const lower = pass.toLowerCase();
  let hint = '';
  if (COMMON.some((c) => lower.includes(c))) {
    bits = Math.min(bits, 20);
    hint = 'Contains a very common password.';
  }
  if (len < MIN_LENGTH) {
    bits = Math.min(bits, 25);
    hint = `Use at least ${MIN_LENGTH} characters.`;
  }

  let level: StrengthLevel;
  if (bits < 45) level = 1;
  else if (bits < 60) level = 2;
  else if (bits < 80) level = 3;
  else level = 4;

  if (!hint && level < 3) hint = 'Longer is stronger: try 4–6 random words or 16+ mixed characters.';
  const label = ['', 'Weak', 'Fair', 'Strong', 'Very strong'][level]!;
  return { level, label, bits: Math.round(bits), hint };
}
