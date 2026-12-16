import type { DecryptResult } from './cipher';
import type { ErrorCode } from './errors';
import type { PresetId } from './kdf';
import type { EncryptOptions } from './v2';

export type CryptoRequest =
  | { op: 'encrypt'; text: string; passphrase: string; options: EncryptOptions }
  | { op: 'decrypt'; message: string; passphrase: string; preferredPreset: PresetId };

export type CryptoResponse =
  | { kind: 'ready' }
  | { kind: 'progress'; step: number; of: number }
  | { kind: 'encrypted'; result: string }
  | { kind: 'decrypted'; result: DecryptResult }
  | { kind: 'error'; code: ErrorCode; message: string };
