import { type DecryptResult, decryptText, encryptText } from './cipher';
import { CipherVaultError, isCipherVaultError } from './errors';
import type { PresetId } from './kdf';
import type { CryptoRequest, CryptoResponse } from './protocol';
import type { EncryptOptions } from './v2';
import workerUrl from './worker.ts?worker&url';

type Progress = (step: number, of: number) => void;

/* ---------- Trusted Types: the only script URLs this app ever creates ---------- */

interface TTPolicy {
  createScriptURL(url: string): unknown;
}
interface TTFactory {
  createPolicy(name: string, rules: { createScriptURL(url: string): string }): TTPolicy;
}

let policy: TTPolicy | null | undefined;

/** Same-origin script URLs only (worker and service worker). */
export function trustedScriptURL(url: string): string {
  if (policy === undefined) {
    const tt = (globalThis as unknown as { trustedTypes?: TTFactory }).trustedTypes;
    policy = tt
      ? tt.createPolicy('ciphervault', {
          createScriptURL(u: string) {
            const parsed = new URL(u, location.href);
            if (parsed.origin !== location.origin) throw new TypeError('Blocked cross-origin script URL');
            return parsed.href;
          },
        })
      : null;
  }
  return (policy ? policy.createScriptURL(url) : url) as string;
}

/* ---------- running operations ---------- */

/** Run on the main thread (used only if workers cannot start, e.g. some file:// contexts). */
async function runInline(req: CryptoRequest, onProgress?: Progress): Promise<string | DecryptResult> {
  return req.op === 'encrypt'
    ? encryptText(req.text, req.passphrase, req.options)
    : decryptText(req.message, req.passphrase, { preferredPreset: req.preferredPreset, ...(onProgress ? { onProgress } : {}) });
}

function run(req: CryptoRequest, onProgress?: Progress): Promise<string | DecryptResult> {
  return new Promise((resolve, reject) => {
    let worker: Worker;
    try {
      worker = new Worker(trustedScriptURL(workerUrl), { type: 'module', name: 'ciphervault-crypto' });
    } catch {
      runInline(req, onProgress).then(resolve, reject);
      return;
    }
    let started = false;
    const done = () => worker.terminate();

    worker.onmessage = (ev: MessageEvent<CryptoResponse>) => {
      const data = ev.data;
      switch (data.kind) {
        case 'ready':
          started = true;
          worker.postMessage(req);
          return;
        case 'progress':
          onProgress?.(data.step, data.of);
          return;
        case 'encrypted':
        case 'decrypted':
          done();
          resolve(data.result);
          return;
        case 'error':
          done();
          reject(new CipherVaultError(data.code, data.message));
      }
    };
    worker.onerror = (ev) => {
      ev.preventDefault();
      done();
      if (!started) runInline(req, onProgress).then(resolve, reject);
      else reject(new CipherVaultError('INTERNAL', 'The operation failed. The device may not have enough memory.'));
    };
  });
}

export function encrypt(text: string, passphrase: string, options: EncryptOptions): Promise<string> {
  return run({ op: 'encrypt', text, passphrase, options: { ...options } }) as Promise<string>;
}

export function decrypt(message: string, passphrase: string, preferredPreset: PresetId, onProgress?: Progress): Promise<DecryptResult> {
  return run({ op: 'decrypt', message, passphrase, preferredPreset }, onProgress) as Promise<DecryptResult>;
}

export function errorMessage(e: unknown): string {
  return isCipherVaultError(e) ? e.message : 'Something went wrong. Nothing was revealed.';
}
