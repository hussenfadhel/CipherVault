import {
  ALGORITHM_IDS,
  type AlgorithmChoice,
  encryptedLength,
  MAX_PLAINTEXT_BYTES,
  PADDING_IDS,
  type PaddingId,
  PRESET_IDS,
  type PresetId,
} from '../crypto';
import { encrypt, errorMessage } from '../crypto/client';
import { ALGORITHM_INFO, PADDING_INFO, PRESET_INFO } from './algorithms';
import {
  $,
  confirmAction,
  copySensitive,
  downloadText,
  formatCount,
  maskAllPassphrases,
  setBusy,
  setPassVisible,
  setStatus,
  toast,
  watchCapsLock,
} from './dom';
import { generatePassphrase } from './generator';
import { getSettings, onSettingsChange } from './settings';
import { ACCEPTABLE_LEVEL, estimateStrength } from './strength';

const utf8 = new TextEncoder();
const fmt = (n: number) => n.toLocaleString('en-US');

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
  const algBox = $('enc-alg');
  const presetSel = $<HTMLSelectElement>('enc-preset');
  const paddingSel = $<HTMLSelectElement>('enc-padding');
  const summary = $('enc-opt-summary');
  let running = false;

  // On phones the option list is taller than the screen: start folded, the summary line still shows the choice.
  if (matchMedia('(max-width: 720px)').matches) $<HTMLDetailsElement>('enc-options').open = false;

  /* ---------- options: built with DOM APIs (no HTML strings) ---------- */

  const sizeEls = new Map<AlgorithmChoice, HTMLElement>();
  for (const id of ['random', ...ALGORITHM_IDS] as AlgorithmChoice[]) {
    const label = document.createElement('label');
    const input = document.createElement('input');
    input.type = 'radio';
    input.name = 'enc-alg';
    input.value = id;
    input.autocomplete = 'off';
    const body = document.createElement('span');
    const name = document.createElement('strong');
    name.textContent = ALGORITHM_INFO[id].name;
    const detail = document.createElement('small');
    detail.textContent = ALGORITHM_INFO[id].detail;
    body.append(name, detail);
    const size = document.createElement('span');
    size.className = 'size';
    sizeEls.set(id, size);
    label.append(input, body, size);
    algBox.append(label);
  }
  for (const id of PRESET_IDS) presetSel.add(new Option(`${PRESET_INFO[id].name} — ${PRESET_INFO[id].detail}`, id));
  for (const id of PADDING_IDS) paddingSel.add(new Option(PADDING_INFO[id], id));

  const algorithm = (): AlgorithmChoice =>
    (algBox.querySelector<HTMLInputElement>('input:checked')?.value as AlgorithmChoice) ?? 'aes-256-gcm';
  const padding = () => paddingSel.value as PaddingId;
  const preset = () => presetSel.value as PresetId;

  const applyDefaults = () => {
    const s = getSettings();
    algBox.querySelectorAll<HTMLInputElement>('input').forEach((r) => (r.checked = r.value === s.algorithm));
    presetSel.value = s.preset;
    paddingSel.value = s.padding;
    updateSizes();
  };

  /** Show, for the current text, the exact size every option would produce. */
  const sizeText = (choice: AlgorithmChoice, bytes: number, pad: PaddingId): string => {
    if (choice !== 'random') return `${fmt(encryptedLength(bytes, choice, pad))} chars`;
    const all = ALGORITHM_IDS.map((a) => encryptedLength(bytes, a, pad));
    const lo = Math.min(...all);
    const hi = Math.max(...all);
    return lo === hi ? `${fmt(lo)} chars` : `${fmt(lo)}–${fmt(hi)} chars`;
  };

  function updateSizes() {
    const bytes = utf8.encode(text.value).length;
    const pad = padding();
    for (const [id, el] of sizeEls) el.textContent = sizeText(id, bytes, pad);
    for (const opt of Array.from(paddingSel.options)) {
      const p = opt.value as PaddingId;
      opt.textContent = `${PADDING_INFO[p]} — ${sizeText(algorithm(), bytes, p)}`;
    }
    summary.textContent = `${ALGORITHM_INFO[algorithm()].name.replace(/^Cascade:.*/, 'Cascade')} · ${PRESET_INFO[preset()].name} · ${sizeText(algorithm(), bytes, pad)}`;
  }

  algBox.addEventListener('change', () => {
    updateSizes();
    if (!outCard.hidden) hideOutput();
  });
  presetSel.addEventListener('change', () => {
    updateSizes();
    if (!outCard.hidden) hideOutput();
  });
  paddingSel.addEventListener('change', () => {
    updateSizes();
    if (!outCard.hidden) hideOutput();
  });
  onSettingsChange(applyDefaults);

  /* ---------- passphrase ---------- */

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
    updateSizes();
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
  watchCapsLock([pass, pass2], $('enc-caps'));

  $('enc-generate').addEventListener('click', async () => {
    if (pass.value && !(await confirmAction('Replace the passphrase you typed with a new random one?', 'Replace'))) return;
    const p = generatePassphrase();
    pass.value = pass2.value = p;
    setPassVisible(document.querySelector<HTMLButtonElement>('[data-toggle-pass="enc-pass enc-pass2"]')!, true);
    updateStrength();
    setStatus(
      status,
      'A random 7-word passphrase was generated (77 bits). Write it down or store it in a password manager before encrypting: it cannot be recovered.',
      'info',
    );
  });

  /* ---------- encrypt ---------- */

  go.addEventListener('click', async () => {
    if (running) return;
    const settings = getSettings();

    if (text.value.length === 0) return fail('Enter some text to encrypt.', text);
    if (utf8.encode(text.value).length > MAX_PLAINTEXT_BYTES) return fail('The text is too large (limit: 1 MiB).', text);
    if (!pass.value) return fail('Enter a passphrase.', pass);
    if (pass.value !== pass2.value) return fail('The passphrases do not match.', pass2);
    const strength = estimateStrength(pass.value);
    if (settings.blockWeakPassphrases && strength.level < ACCEPTABLE_LEVEL) {
      return fail('This passphrase is too weak. Make it longer, or use Generate (you can change this in Settings).', pass);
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
      const result = await encrypt(text.value, pass.value, { algorithm: algorithm(), preset: preset(), padding: padding() });
      out.value = result;
      outCount.textContent = `${fmt(result.length)} characters`;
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
    downloadText(out.value + '\n', `encrypted-${stamp}.txt`);
    toast('Saved encrypted message as a file.', 'success');
  });

  const clear = () => {
    text.value = pass.value = pass2.value = '';
    hideOutput();
    applyDefaults();
    updateCount();
    updateStrength();
    updateSizes();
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
  applyDefaults();
  return { clear };
}
