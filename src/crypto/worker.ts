/**
 * Runs key derivation and encryption off the UI thread. A fresh worker is
 * created for every operation and terminated afterwards, which releases its
 * WebAssembly memory (where Argon2 processed the passphrase) as a whole.
 */
import { decryptText, encryptText } from './cipher';
import { isCipherVaultError } from './errors';
import type { CryptoRequest, CryptoResponse } from './protocol';

interface WorkerScope {
  onmessage: ((ev: MessageEvent<CryptoRequest>) => void) | null;
  postMessage(message: unknown): void;
}
const ctx = self as unknown as WorkerScope;

ctx.onmessage = async (ev: MessageEvent<CryptoRequest>) => {
  const req = ev.data;
  let res: CryptoResponse;
  try {
    const result =
      req.op === 'encrypt'
        ? await encryptText(req.text, req.passphrase, req.params)
        : await decryptText(req.message, req.passphrase);
    res = { ok: true, result };
  } catch (e) {
    res = isCipherVaultError(e)
      ? { ok: false, code: e.code, message: e.message }
      : { ok: false, code: 'INTERNAL', message: 'Unexpected error.' };
  }
  ctx.postMessage(res);
};

ctx.postMessage({ ready: true });
