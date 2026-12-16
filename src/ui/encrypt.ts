import { MAX_PLAINTEXT_BYTES, PRESETS } from '../crypto';
import { encrypt, errorMessage } from '../crypto/client';
import {
  $,
  confirmAction,
  copySensitive,
  downloadText,
  formatCount,
  maskAllPassphrases,
  setBusy,
  setStatus,
  toast,
} from './dom';
import { getSettings } from './settings';
import { ACCEPTABLE_LEVEL, estimateStrength } from './strength';

const utf8 = new TextEncoder();

export function initEncrypt(): { clear: () => void } {
  const text = $<HTMLTextAreaElement>('enc-text');
  const pass = $<HTMLInputElement>('enc-pass');
  const pass2 = $<HTMLInputElement>('enc-pass2');
  const meter = $('enc-meter');
  const strengthHint = $('enc-strength-hint');
  const matchHint = $('enc-match');
  const count = $('enc-count');
  const go = $<HTMLButtonElement>('enc-go');
  const status = $('enc-status');
  const outCard = $('enc-out-card');
  const out = $<HTMLTextAreaElement>('enc-out');
  const outCount = $('enc-out-count');
  let running = false;

  const updateCount = () => {
    count.textContent = formatCount(text.value);
  };

  const updateStrength = () => {
    const s = estimateStrength(pass.value);
    meter.dataset.level = String(s.level);
    strengthHint.textContent = s.level ? `${s.label}${s.hint ? ` — ${s.hint}` : ''}` : '';
    strengthHint.className = `hint strength-${s.level}`;
    updateMatch();
  };

  const updateMatch = () => {
    if (!pass2.value) {
      matchHint.textContent = '';
      matchHint.className = 'hint';
    } else if (pass2.value === pass.value) {
      matchHint.textContent = 'Passphrases match.';
      matchHint.className = 'hint ok';
    } else {
      matchHint.textContent = 'Passphrases do not match.';
      matchHint.className = 'hint bad';
    }
  };

  const hideOutput = () => {
    out.value = '';
    outCard.hidden = true;
  };

  text.addEventListener('input', () => {
    updateCount();
    if (!outCard.hidden) hideOutput(); // output no longer matches the input
    setStatus(status, '');
  });
  pass.addEventListener('input', () => {
    updateStrength();
    setStatus(status, '');
  });
  pass2.addEventListener('input', () => {
    updateMatch();
    setStatus(status, '');
  });

  go.addEventListener('click', async () => {
    if (running) return;
    const settings = getSettings();

    if (text.value.length === 0) return fail('Enter some text to encrypt.', text);
    if (utf8.encode(text.value).length > MAX_PLAINTEXT_BYTES) return fail('The text is too large (limit: 1 MiB).', text);
    if (!pass.value) return fail('Enter a passphrase.', pass);
    if (pass.value !== pass2.value) return fail('The passphrases do not match.', pass2);
    const strength = estimateStrength(pass.value);
    if (settings.blockWeakPassphrases && strength.level < ACCEPTABLE_LEVEL) {
      return fail('This passphrase is too weak. Make it longer (you can change this in Settings).', pass);
    }
    if (/^\s|\s$/.test(pass.value)) {
      const ok = await confirmAction(
        'Your passphrase starts or ends with a space. Spaces count, and you will need to type it exactly the same way to decrypt.',
        'Continue',
      );
      if (!ok) return;
    }

    running = true;
    setBusy(go, true, 'Encrypting…');
    setStatus(status, 'Deriving key with Argon2id…', 'info');
    try {
      const result = await encrypt(text.value, pass.value, PRESETS[settings.preset]);
      out.value = result;
      outCount.textContent = `${result.length.toLocaleString()} characters`;
      outCard.hidden = false;
      setStatus(status, 'Encrypted. Copy the message below and store it anywhere.', 'success');
      if (settings.clearPassphraseAfterUse) {
        pass.value = pass2.value = '';
        updateStrength();
        maskAllPassphrases();
      }
      outCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    } catch (e) {
      setStatus(status, errorMessage(e), 'error');
    } finally {
      running = false;
      setBusy(go, false, '');
    }
  });

  function fail(msg: string, focus: HTMLElement) {
    setStatus(status, msg, 'error');
    focus.focus();
  }

  $('enc-copy').addEventListener('click', () => void copySensitive(out.value, 'Encrypted message'));
  $('enc-save').addEventListener('click', () => {
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
    downloadText(out.value + '\n', `ciphervault-${stamp}.txt`);
    toast('Saved encrypted message as a file.', 'success');
  });

  const clear = () => {
    text.value = pass.value = pass2.value = '';
    hideOutput();
    updateCount();
    updateStrength();
    maskAllPassphrases();
    setStatus(status, '');
  };

  $('enc-clear').addEventListener('click', async () => {
    const hasContent = text.value || pass.value || pass2.value || out.value;
    if (!hasContent) return;
    if (await confirmAction('Clear the text, passphrase and encrypted output from this screen?')) {
      clear();
      toast('Cleared.', 'info');
      text.focus();
    }
  });

  updateCount();
  return { clear };
}
