import { decryptText, encryptText } from './cipher';
import { CipherVaultError, isCipherVaultError } from './errors';
import type { KdfParams } from './format';
import type { CryptoRequest, CryptoResponse } from './protocol';

/** Run on the main thread (used only if workers cannot start, e.g. some file:// contexts). */
async function runInline(req: CryptoRequest): Promise<string> {
  return req.op === 'encrypt' ? encryptText(req.text, req.passphrase, req.params) : decryptText(req.message, req.passphrase);
}

function runInWorker(req: CryptoRequest): Promise<string> {
  return new Promise((resolve, reject) => {
    let worker: Worker;
    try {
      worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module', name: 'ciphervault-crypto' });
    } catch {
      runInline(req).then(resolve, reject);
      return;
    }
    let started = false;
    const done = () => worker.terminate();

    worker.onmessage = (ev: MessageEvent<CryptoResponse | { ready: true }>) => {
      const data = ev.data;
      if ('ready' in data) {
        started = true;
        worker.postMessage(req);
        return;
      }
      done();
      if (data.ok) resolve(data.result);
      else reject(new CipherVaultError(data.code, data.message));
    };
    worker.onerror = (ev) => {
      ev.preventDefault();
      done();
      if (!started) runInline(req).then(resolve, reject);
      else reject(new CipherVaultError('INTERNAL', 'The operation failed. The device may not have enough memory.'));
    };
  });
}

export function encrypt(text: string, passphrase: string, params: KdfParams): Promise<string> {
  return runInWorker({ op: 'encrypt', text, passphrase, params: { ...params } });
}

export function decrypt(message: string, passphrase: string): Promise<string> {
  return runInWorker({ op: 'decrypt', message, passphrase });
}

export function errorMessage(e: unknown): string {
  return isCipherVaultError(e) ? e.message : 'Something went wrong. Nothing was revealed.';
}
