import type { ErrorCode } from './errors';
import type { KdfParams } from './format';

export type CryptoRequest =
  | { op: 'encrypt'; text: string; passphrase: string; params: KdfParams }
  | { op: 'decrypt'; message: string; passphrase: string };

export type CryptoResponse = { ok: true; result: string } | { ok: false; code: ErrorCode; message: string };
