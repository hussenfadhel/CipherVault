import { getSettings } from './settings';

export function $<T extends HTMLElement = HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el as T;
}

/* ---------- toasts ---------- */

export type Tone = 'success' | 'error' | 'info';

export function toast(message: string, tone: Tone = 'info', ms = 3200): void {
  const host = $('toasts');
  const el = document.createElement('div');
  el.className = `toast toast-${tone}`;
  el.setAttribute('role', tone === 'error' ? 'alert' : 'status');
  el.textContent = message;
  host.append(el);
  setTimeout(() => {
    el.classList.add('leaving');
    setTimeout(() => el.remove(), 250);
  }, ms);
}

/** Inline status line under a form. */
export function setStatus(el: HTMLElement, message: string, tone: Tone | '' = ''): void {
  el.textContent = message;
  el.className = `status${tone ? ` status-${tone}` : ''}`;
}

/* ---------- confirmation dialog ---------- */

export function confirmAction(message: string, confirmLabel = 'Clear'): Promise<boolean> {
  const dlg = $<HTMLDialogElement>('confirm');
  $('confirm-msg').textContent = message;
  $('confirm-yes').textContent = confirmLabel;
  return new Promise((resolve) => {
    const finish = (v: boolean) => {
      dlg.removeEventListener('close', onClose);
      yes.onclick = no.onclick = null;
      if (dlg.open) dlg.close();
      resolve(v);
    };
    const onClose = () => finish(false);
    const yes = $('confirm-yes');
    const no = $('confirm-no');
    yes.onclick = () => finish(true);
    no.onclick = () => finish(false);
    dlg.addEventListener('close', onClose);
    dlg.showModal();
    no.focus(); // safe default
  });
}

/* ---------- busy state ---------- */

export function setBusy(btn: HTMLButtonElement, busy: boolean, busyLabel: string): void {
  const label = btn.querySelector('span');
  if (busy) {
    btn.dataset.label = label?.textContent ?? '';
    if (label) label.textContent = busyLabel;
    btn.classList.add('busy');
    btn.disabled = true;
    btn.setAttribute('aria-busy', 'true');
  } else {
    if (label && btn.dataset.label !== undefined) label.textContent = btn.dataset.label;
    btn.classList.remove('busy');
    btn.disabled = false;
    btn.removeAttribute('aria-busy');
  }
}

/* ---------- show / hide passphrase ---------- */

export function wirePassphraseToggles(): void {
  document.querySelectorAll<HTMLButtonElement>('[data-toggle-pass]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const show = btn.getAttribute('aria-pressed') !== 'true';
      setPassVisible(btn, show);
    });
  });
}

export function setPassVisible(btn: HTMLButtonElement, show: boolean): void {
  for (const id of btn.dataset.togglePass!.split(' ')) $<HTMLInputElement>(id).type = show ? 'text' : 'password';
  btn.setAttribute('aria-pressed', String(show));
  btn.setAttribute('aria-label', show ? 'Hide passphrase' : 'Show passphrase');
  btn.querySelector('use')!.setAttribute('href', show ? '#i-eye-off' : '#i-eye');
}

/** Re-mask all passphrase fields (e.g. after clearing). */
export function maskAllPassphrases(): void {
  document.querySelectorAll<HTMLButtonElement>('[data-toggle-pass]').forEach((b) => setPassVisible(b, false));
}

/* ---------- clipboard ---------- */

let pendingClipboardClear: string | null = null;
let clipboardTimer: ReturnType<typeof setTimeout> | undefined;

export async function copySensitive(text: string, what: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    toast('Copy failed. Select the text and copy it manually.', 'error');
    return;
  }
  const secs = getSettings().clipboardClearSec;
  clearTimeout(clipboardTimer);
  pendingClipboardClear = null;
  if (secs > 0) {
    clipboardTimer = setTimeout(() => {
      pendingClipboardClear = text;
      void tryClearClipboard();
    }, secs * 1000);
    toast(`${what} copied. Clipboard will be cleared in ${secs} s.`, 'success');
  } else {
    toast(`${what} copied.`, 'success');
  }
}

/**
 * Clears the clipboard only if it still holds what we put there (when the
 * browser lets us check). Browsers allow this only while the page has focus,
 * so a failed attempt is retried when the user returns to the app.
 */
export async function tryClearClipboard(): Promise<void> {
  const expected = pendingClipboardClear;
  if (expected === null || !document.hasFocus()) return;
  try {
    let current: string | null = null;
    try {
      current = await navigator.clipboard.readText();
    } catch {
      current = null; // reading not permitted: clear anyway, erring on the side of privacy
    }
    if (current === null || current === expected) await navigator.clipboard.writeText('');
    pendingClipboardClear = null;
  } catch {
    /* still not allowed; retry on next focus */
  }
}

/* ---------- misc ---------- */

export function downloadText(text: string, filename: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.rel = 'noopener';
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function formatCount(text: string): string {
  const chars = Array.from(text).length;
  return `${chars.toLocaleString()} character${chars === 1 ? '' : 's'}`;
}

/** Show a warning while Caps Lock is on in any of the given fields. */
export function watchCapsLock(inputs: HTMLInputElement[], warning: HTMLElement): void {
  const check = (e: KeyboardEvent) => {
    if (typeof e.getModifierState === 'function') warning.hidden = !e.getModifierState('CapsLock');
  };
  for (const input of inputs) {
    input.addEventListener('keydown', check);
    input.addEventListener('keyup', check);
    input.addEventListener('blur', () => (warning.hidden = true));
  }
}
