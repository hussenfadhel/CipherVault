import './styles.css';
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

function boot(): void {
  applyTheme(getSettings());
  onSettingsChange(applyTheme);

  wirePassphraseToggles();
  const enc = initEncrypt();
  const dec = initDecrypt();
  initSettingsView();
  $('app-version').textContent = `v${__APP_VERSION__}`;

  window.addEventListener('hashchange', showRoute);
  showRoute();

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
    document.querySelector('main')!.insertAdjacentHTML(
      'afterbegin',
      '<p class="note warn-note">Secure cryptography is unavailable in this context. Open CipherVault over HTTPS, from localhost, or as an installed app.</p>',
    );
  }

  // Offline support. The service worker only caches the app's own files.
  if (import.meta.env.PROD && 'serviceWorker' in navigator && window.isSecureContext) {
    const hadController = !!navigator.serviceWorker.controller;
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      if (hadController) toast('A new version of CipherVault is ready. Reload to use it.', 'info', 8000);
    });
    navigator.serviceWorker.register('./sw.js', { scope: './' }).catch(() => {
      /* offline caching unavailable; the app still works while open */
    });
  }
}

boot();
