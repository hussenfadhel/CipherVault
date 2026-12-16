import { inspectMessage, isCipherVaultError, isWeakerThan, PRESETS } from '../crypto';
import { decrypt, errorMessage } from '../crypto/client';
import { $, confirmAction, copySensitive, maskAllPassphrases, setBusy, setStatus, toast } from './dom';
import { getSettings } from './settings';

const MAX_FILE_BYTES = 4 * 1024 * 1024;

function describe(memoryKiB: number, iterations: number, parallelism: number): string {
  const mem = memoryKiB >= 1024 ? `${Math.round(memoryKiB / 1024)} MiB` : `${memoryKiB} KiB`;
  return `Argon2id ${mem}, ${iterations} pass${iterations === 1 ? '' : 'es'}, ${parallelism} lane${parallelism === 1 ? '' : 's'}`;
}

export function initDecrypt(): { clear: () => void; hideOutput: () => void } {
  const input = $<HTMLTextAreaElement>('dec-in');
  const check = $('dec-check');
  const pass = $<HTMLInputElement>('dec-pass');
  const go = $<HTMLButtonElement>('dec-go');
  const status = $('dec-status');
  const outCard = $('dec-out-card');
  const out = $<HTMLTextAreaElement>('dec-out');
  const timerEl = $('dec-timer');
  const upgrade = $('dec-upgrade');
  const fileInput = $<HTMLInputElement>('dec-file');
  let running = false;
  let hideAt = 0;
  let tick: ReturnType<typeof setInterval> | undefined;

  /** Validate the pasted message live, without a passphrase. */
  const validate = (): boolean => {
    const v = input.value.trim();
    if (!v) {
      check.textContent = '';
      check.className = 'hint';
      return false;
    }
    try {
      const info = inspectMessage(v);
      const p = info.kdfParams;
      check.textContent = `✓ Valid CipherVault v${info.version} message · AES-256-GCM · ${describe(p.memoryKiB, p.iterations, p.parallelism)}`;
      check.className = 'hint ok';
      return true;
    } catch (e) {
      check.textContent = isCipherVaultError(e) ? e.message : 'Not a valid message.';
      check.className = 'hint bad';
      return false;
    }
  };

  const hideOutput = () => {
    out.value = '';
    outCard.hidden = true;
    upgrade.hidden = true;
    clearInterval(tick);
    timerEl.textContent = '';
  };

  const startAutoHide = () => {
    clearInterval(tick);
    const secs = getSettings().autoHideSec;
    if (!secs) {
      timerEl.textContent = '';
      return;
    }
    hideAt = Date.now() + secs * 1000;
    const update = () => {
      const left = Math.max(0, Math.ceil((hideAt - Date.now()) / 1000));
      timerEl.textContent = `Hides in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`;
      if (left === 0) {
        hideOutput();
        setStatus(status, 'Decrypted text was hidden automatically.', 'info');
      }
    };
    update();
    tick = setInterval(update, 1000);
  };

  input.addEventListener('input', () => {
    validate();
    setStatus(status, '');
    if (!outCard.hidden) hideOutput();
  });
  pass.addEventListener('input', () => setStatus(status, ''));
  pass.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') go.click();
  });

  $('dec-paste').addEventListener('click', async () => {
    try {
      const t = await navigator.clipboard.readText();
      if (!t) return toast('The clipboard is empty.', 'info');
      input.value = t.trim();
      input.dispatchEvent(new Event('input'));
      pass.focus();
    } catch {
      toast('This browser blocked clipboard access. Long-press or right-click the box and choose Paste.', 'error', 5000);
      input.focus();
    }
  });

  $('dec-open').addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', async () => {
    const f = fileInput.files?.[0];
    fileInput.value = '';
    if (!f) return;
    if (f.size > MAX_FILE_BYTES) return toast('That file is too large to be a CipherVault message.', 'error');
    input.value = (await f.text()).trim();
    input.dispatchEvent(new Event('input'));
    pass.focus();
  });

  go.addEventListener('click', async () => {
    if (running) return;
    if (!input.value.trim()) {
      setStatus(status, 'Paste an encrypted message first.', 'error');
      return input.focus();
    }
    if (!validate()) {
      setStatus(status, check.textContent ?? 'Not a valid message.', 'error');
      return input.focus();
    }
    if (!pass.value) {
      setStatus(status, 'Enter the passphrase.', 'error');
      return pass.focus();
    }

    running = true;
    hideOutput();
    setBusy(go, true, 'Decrypting…');
    setStatus(status, 'Deriving key with Argon2id…', 'info');
    try {
      const message = input.value.trim();
      const text = await decrypt(message, pass.value);
      // Reached only after the authentication tag verified.
      out.value = text;
      outCard.hidden = false;
      setStatus(status, 'Decrypted and verified: the message is authentic and unmodified.', 'success');

      const p = inspectMessage(message).kdfParams;
      const preferred = PRESETS[getSettings().preset];
      upgrade.hidden = !isWeakerThan(p, preferred);
      upgrade.textContent =
        'This message uses lighter key-derivation settings than your current preference. Consider re-encrypting it.';

      if (getSettings().clearPassphraseAfterUse) {
        pass.value = '';
        maskAllPassphrases();
      }
      startAutoHide();
    } catch (e) {
      setStatus(status, errorMessage(e), 'error');
      pass.select();
    } finally {
      running = false;
      setBusy(go, false, '');
    }
  });

  $('dec-copy').addEventListener('click', () => void copySensitive(out.value, 'Decrypted text'));
  $('dec-hide').addEventListener('click', () => {
    hideOutput();
    setStatus(status, 'Decrypted text hidden.', 'info');
  });

  const clear = () => {
    input.value = pass.value = '';
    hideOutput();
    validate();
    maskAllPassphrases();
    setStatus(status, '');
  };

  $('dec-clear').addEventListener('click', async () => {
    if (!input.value && !pass.value && !out.value) return;
    if (await confirmAction('Clear the encrypted message, passphrase and decrypted text from this screen?')) {
      clear();
      toast('Cleared.', 'info');
      input.focus();
    }
  });

  return { clear, hideOutput };
}
