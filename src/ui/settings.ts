import { ALGORITHM_IDS, type AlgorithmChoice, DEFAULT_OPTIONS, PADDING_IDS, type PaddingId, type PresetId, PRESETS } from '../crypto';

/**
 * Only non-sensitive preferences are stored (localStorage, this device only).
 * Passphrases, plaintext and encrypted messages are never persisted.
 */
export interface Settings {
  theme: 'system' | 'light' | 'dark';
  preset: PresetId;
  algorithm: AlgorithmChoice;
  padding: PaddingId;
  /** Seconds after copying before CipherVault tries to clear the clipboard. 0 = never. */
  clipboardClearSec: number;
  /** Seconds before decrypted text is hidden automatically. 0 = never. */
  autoHideSec: number;
  clearPassphraseAfterUse: boolean;
  blockWeakPassphrases: boolean;
  clearWhenHidden: boolean;
}

const KEY = 'ciphervault.settings.v1';

export const DEFAULTS: Readonly<Settings> = Object.freeze({
  theme: 'system',
  preset: DEFAULT_OPTIONS.preset,
  algorithm: DEFAULT_OPTIONS.algorithm,
  padding: DEFAULT_OPTIONS.padding,
  clipboardClearSec: 60,
  autoHideSec: 120,
  clearPassphraseAfterUse: true,
  blockWeakPassphrases: true,
  clearWhenHidden: false,
});

const CHOICES = {
  theme: ['system', 'light', 'dark'],
  preset: Object.keys(PRESETS),
  algorithm: ['random', ...ALGORITHM_IDS],
  padding: PADDING_IDS,
  clipboardClearSec: [0, 30, 60, 120],
  autoHideSec: [0, 60, 120, 300],
} as const;

function sanitize(raw: unknown): Settings {
  const s: Settings = { ...DEFAULTS };
  if (!raw || typeof raw !== 'object') return s;
  const r = raw as Record<string, unknown>;
  for (const k of Object.keys(CHOICES) as (keyof typeof CHOICES)[]) {
    if ((CHOICES[k] as readonly unknown[]).includes(r[k])) (s as unknown as Record<string, unknown>)[k] = r[k];
  }
  for (const k of ['clearPassphraseAfterUse', 'blockWeakPassphrases', 'clearWhenHidden'] as const) {
    if (typeof r[k] === 'boolean') s[k] = r[k];
  }
  return s;
}

let current: Settings = load();
const listeners = new Set<(s: Settings) => void>();

function load(): Settings {
  try {
    return sanitize(JSON.parse(localStorage.getItem(KEY) ?? 'null'));
  } catch {
    return { ...DEFAULTS };
  }
}

export function getSettings(): Readonly<Settings> {
  return current;
}

export function updateSettings(patch: Partial<Settings>): void {
  current = sanitize({ ...current, ...patch });
  try {
    localStorage.setItem(KEY, JSON.stringify(current));
  } catch {
    /* storage may be unavailable (private mode); settings then last for this session */
  }
  listeners.forEach((fn) => fn(current));
}

export function resetSettings(): void {
  try {
    localStorage.removeItem(KEY);
  } catch {
    /* ignore */
  }
  current = { ...DEFAULTS };
  listeners.forEach((fn) => fn(current));
}

export function onSettingsChange(fn: (s: Settings) => void): void {
  listeners.add(fn);
}
