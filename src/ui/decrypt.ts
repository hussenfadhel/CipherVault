import { inspectMessage, isCipherVaultError, isWeakerPreset } from '../crypto';
import { decrypt, errorMessage } from '../crypto/client';
import { algorithmName, PRESET_INFO } from './algorithms';
import { $, confirmAction, copySensitive, maskAllPassphrases, setBusy, setStatus, toast, watchCapsLock } from './dom';
import { getSettings } from './settings';

const MAX_FILE_BYTES = 4 * 1024 * 1024;

export function initDecrypt(): { clear: () => void; hideOutput: () => void } {
  const input = $<HTMLTextAreaElement>('dec-in');
  const check = $('dec-check');
  const pass = $<HTMLInputElement>('dec-pass');
  const go = $<HTMLButtonElement>('dec-go');
  const status = $('dec-status');
  const outCard = $('dec-out-card');
  const out = $<HTMLTextAreaElement>('dec-out');
  const timerEl = $('dec-timer');
  const info = $('dec-info');
  const upgrade = $('dec-upgrade');
  const fileInput = $<HTMLInputElement>('dec-file');
  let running = false;
  let hideAt = 0;
  let tick: ReturnType<typeof setInterval> | undefined;

  /** Validate the pasted message live, without a passphrase. Only its size is visible. */
  const validate = (): boolean => {
    const v = input.value.trim();
    if (!v) {
      check.textContent = '';
      check.className = 'hint';
      return false;
    }
    try {
      const m = inspectMessage(v);
      check.textContent =
        m.format === 1
          ? '✓ CipherVault message in the older v1 format.'
          : `✓ Looks like an encrypted message (${m.bytes.toLocaleString('en-US')} bytes). Its algorithm and settings are hidden and are found when you decrypt.`;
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
    info.textContent = '';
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
  watchCapsLock([pass], $('dec-caps'));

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
      const settings = getSettings();
      const r = await decrypt(input.value.trim(), pass.value, settings.preset, (step, of) => {
        setStatus(status, `Deriving key with Argon2id… (key strength ${step} of ${of})`, 'info');
      });
      // Reached only after the authentication tag verified.
      out.value = r.text;
      outCard.hidden = false;
      setStatus(status, 'Decrypted and verified: the message is authentic and unmodified.', 'success');

      const strength = r.preset === 'custom' ? 'custom key strength' : `${PRESET_INFO[r.preset].name} key strength`;
      info.textContent = `Encrypted with ${algorithmName(r.algorithm)} · ${strength}${r.format === 1 ? ' · older v1 format' : ''}.`;
      if (r.format === 1) {
        upgrade.textContent =
          'This message uses the older v1 format, whose header shows the algorithm and settings. Re-encrypt it to hide them.';
        upgrade.hidden = false;
      } else if (isWeakerPreset(r.preset, settings.preset)) {
        upgrade.textContent = 'This message uses a lighter key strength than your current default. Consider re-encrypting it.';
        upgrade.hidden = false;
      }

      if (settings.clearPassphraseAfterUse) {
        pass.value = '';
        maskAllPassphrases();
      }
      startAutoHide();
      outCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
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
