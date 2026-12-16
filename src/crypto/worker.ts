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
  postMessage(message: CryptoResponse): void;
}
const ctx = self as unknown as WorkerScope;

ctx.onmessage = async (ev: MessageEvent<CryptoRequest>) => {
  const req = ev.data;
  try {
    if (req.op === 'encrypt') {
      ctx.postMessage({ kind: 'encrypted', result: await encryptText(req.text, req.passphrase, req.options) });
    } else {
      const result = await decryptText(req.message, req.passphrase, {
        preferredPreset: req.preferredPreset,
        onProgress: (step, of) => ctx.postMessage({ kind: 'progress', step, of }),
      });
      ctx.postMessage({ kind: 'decrypted', result });
    }
  } catch (e) {
    ctx.postMessage(
      isCipherVaultError(e)
        ? { kind: 'error', code: e.code, message: e.message }
        : { kind: 'error', code: 'INTERNAL', message: 'Unexpected error.' },
    );
  }
};

ctx.postMessage({ kind: 'ready' });
