import './styles.css';
import { trustedScriptURL } from './crypto/client';
import { $, toast, tryClearClipboard, wirePassphraseToggles } from './ui/dom';
import { initDecrypt } from './ui/decrypt';
import { initEncrypt } from './ui/encrypt';
import { getSettings, onSettingsChange, type Settings } from './ui/settings';
import { initSettingsView } from './ui/settingsView';

const ROUTES = ['home', 'encrypt', 'decrypt', 'settings', 'about'] as const;
type Route = (typeof ROUTES)[number];

function applyTheme(s: Settings): void {
  const root = document.documentElement;
  if (s.theme === 'system') root.removeAttribute('data-theme');
  else root.dataset.theme = s.theme;
}

function currentRoute(): Route {
  const r = location.hash.replace(/^#\/?/, '') as Route;
  return ROUTES.includes(r) ? r : 'home';
}

function showRoute(): void {
  const route = currentRoute();
  document.querySelectorAll<HTMLElement>('[data-screen]').forEach((s) => (s.hidden = s.dataset.screen !== route));
  document.querySelectorAll<HTMLAnchorElement>('[data-route]').forEach((a) => {
    if (a.dataset.route === route) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
  const title = { home: '', encrypt: 'Encrypt', decrypt: 'Decrypt', settings: 'Settings', about: 'About & Security' }[route];
  document.title = title ? `${title} · CipherVault` : 'CipherVault';
  window.scrollTo(0, 0);
  // Move focus for keyboard/screen-reader users, without scrolling.
  if (document.activeElement && document.activeElement !== document.body) $('main').focus({ preventScroll: true });
}

/**
 * Clickjacking defence. GitHub Pages cannot send a frame-ancestors header, so the
 * page stays hidden (CSS) unless it is the top-level window. Inside a frame on
 * another site it shows only a link to open it directly.
 */
function refuseFraming(): boolean {
  let framed: boolean;
  try {
    framed = window.top !== window.self;
  } catch {
    framed = true;
  }
  if (!framed) {
    document.documentElement.classList.add('cv-ready');
    return false;
  }
  const p = document.createElement('p');
  p.className = 'note warn-note framed';
  const a = document.createElement('a');
  a.href = location.href;
  a.target = '_top';
  a.rel = 'noopener';
  a.textContent = 'Open CipherVault in its own window';
  p.append('For your safety CipherVault does not run inside other pages. ', a);
  document.body.prepend(p);
  return true;
}

function boot(): void {
  if (refuseFraming()) return;
  applyTheme(getSettings());
  onSettingsChange(applyTheme);

  wirePassphraseToggles();
  const enc = initEncrypt();
  const dec = initDecrypt();
  initSettingsView();
  $('app-version').textContent = `v${__APP_VERSION__}`;

  window.addEventListener('hashchange', showRoute);
  showRoute();

  // Browsers restore form fields on reload and Back/Forward (even with
  // autocomplete="off"), which could bring back plaintext. Wipe everything when the
  // page is shown, and before it is hidden so the back/forward cache keeps no copy.
  const wipeAll = () => {
    enc.clear();
    dec.clear();
  };
  wipeAll();
  window.addEventListener('pageshow', wipeAll);
  window.addEventListener('pagehide', wipeAll);

  // Optional: wipe the screens when the app goes to the background.
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden' && getSettings().clearWhenHidden) {
      enc.clear();
      dec.clear();
    }
  });
  // Pending clipboard clears can only run while the page is focused.
  window.addEventListener('focus', () => void tryClearClipboard());

  if (!globalThis.crypto?.subtle) {
    const note = document.createElement('p');
    note.className = 'note warn-note';
    note.textContent =
      'Secure cryptography is unavailable in this context. Open CipherVault over HTTPS, from localhost, or as an installed app.';
    $('main').prepend(note);
  }

  // Offline support. The service worker only caches the app's own files.
  if (import.meta.env.PROD && 'serviceWorker' in navigator && window.isSecureContext) {
    const hadController = !!navigator.serviceWorker.controller;
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      if (hadController) toast('A new version of CipherVault is ready. Reload to use it.', 'info', 8000);
    });
    navigator.serviceWorker.register(trustedScriptURL('./sw.js'), { scope: './' }).catch(() => {
      /* offline caching unavailable; the app still works while open */
    });
  }
}

boot();
