/**
 * Error codes are deliberately coarse. In format v2 a key-commitment value lets
 * CipherVault tell "wrong passphrase" (AUTH_FAILED) from "right passphrase,
 * modified message" (TAMPERED); this distinction is only visible to someone who
 * already knows the passphrase. Legacy v1 messages report both as AUTH_FAILED.
 */
export type ErrorCode =
  | 'INVALID_FORMAT' // not a well-formed CipherVault message
  | 'UNSUPPORTED_VERSION' // well-formed, but made by a newer/unknown format version
  | 'UNSUPPORTED_PARAMS' // header parameters outside the accepted bounds
  | 'AUTH_FAILED' // wrong passphrase, or not a CipherVault message
  | 'TAMPERED' // passphrase verified, but the ciphertext was modified/corrupted
  | 'INPUT_TOO_LARGE'
  | 'EMPTY_PASSPHRASE'
  | 'CRYPTO_UNAVAILABLE'
  | 'INTERNAL';

export class CipherVaultError extends Error {
  readonly code: ErrorCode;

  constructor(code: ErrorCode, message: string) {
    super(message);
    this.name = 'CipherVaultError';
    this.code = code;
  }
}

export function isCipherVaultError(e: unknown): e is CipherVaultError {
  return e instanceof CipherVaultError;
}
