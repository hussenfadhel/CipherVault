import { describe, expect, it } from 'vitest';
import { ACCEPTABLE_LEVEL, estimateStrength } from '../src/ui/strength';

describe('passphrase strength estimate', () => {
  it('rejects short, common and patterned passphrases', () => {
    for (const p of ['weak', 'password123', 'Password!2024', 'aaaaaaaaaaaaaaaa', 'abcdefghijklmnop', '1234567890123']) {
      expect(estimateStrength(p).level, p).toBeLessThan(ACCEPTABLE_LEVEL);
    }
  });

  it('scores word passphrases per word, not per character', () => {
    expect(estimateStrength('correct horse battery staple').level).toBe(1); // 4 words ≈ 44 bits: weak
    expect(estimateStrength('orbit lantern maple quartz violet').level).toBeGreaterThanOrEqual(ACCEPTABLE_LEVEL);
  });

  it('accepts long random-looking passphrases, including non-Latin scripts', () => {
    expect(estimateStrength('tV9#qL2!mZ8@xR4$').level).toBeGreaterThanOrEqual(3);
    expect(estimateStrength('مفتاح-سري-طويل-جدا-٢٠٢٦').level).toBeGreaterThanOrEqual(ACCEPTABLE_LEVEL);
  });
});
