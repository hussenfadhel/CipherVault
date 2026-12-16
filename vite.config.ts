import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { Plugin } from 'vite';
import { defineConfig } from 'vitest/config';

const pkg = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')) as { version: string };

/**
 * Production Content-Security-Policy. `connect-src 'none'` means the page
 * cannot make fetch/XHR/WebSocket/beacon requests at all, so plaintext and
 * passphrases have no way to leave the device from the page.
 * 'wasm-unsafe-eval' is required to compile the Argon2 WebAssembly module.
 * (frame-ancestors cannot be set from a <meta> tag; set it as a header if hosting.)
 */
const CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "worker-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "manifest-src 'self'",
  "connect-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
  "object-src 'none'",
  // DOM-XSS hardening: string-to-HTML sinks are blocked; the only policy allows same-origin script URLs.
  "require-trusted-types-for 'script'",
  'trusted-types ciphervault',
].join('; ');

const PUBLIC_FILES = ['manifest.webmanifest', 'icon.svg', 'icon-maskable.svg'];

function securityAndOffline(): Plugin {
  return {
    name: 'ciphervault-security-offline',
    apply: 'build',
    enforce: 'post',
    transformIndexHtml() {
      return [{ tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: CSP }, injectTo: 'head-prepend' }];
    },
    generateBundle(_opts, bundle) {
      const files = new Set<string>(['./', 'index.html', ...PUBLIC_FILES]);
      const hash = createHash('sha256');
      for (const [name, item] of Object.entries(bundle).sort(([a], [b]) => a.localeCompare(b))) {
        if (name.endsWith('.map')) continue;
        files.add(name);
        hash.update(name);
        hash.update(item.type === 'chunk' ? item.code : item.source);
      }
      const cacheName = `ciphervault-${pkg.version}-${hash.digest('hex').slice(0, 12)}`;
      this.emitFile({ type: 'asset', fileName: 'sw.js', source: serviceWorker(cacheName, [...files]) });
    },
  };
}

/** Cache-first, app-shell-only service worker. It never handles cross-origin requests. */
function serviceWorker(cacheName: string, files: string[]): string {
  return `/* CipherVault offline cache (generated) */
const CACHE = ${JSON.stringify(cacheName)};
const FILES = ${JSON.stringify(files)};

self.addEventListener('install', (e) => {
  // cache: 'reload' bypasses the HTTP cache, so a stale copy of a file from an older build is never stored.
  const requests = FILES.map((f) => new Request(f, { cache: 'reload' }));
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(requests)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k.startsWith('ciphervault-') && k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET' || new URL(req.url).origin !== self.location.origin) return;
  e.respondWith(
    caches.open(CACHE).then(async (c) => {
      if (req.mode === 'navigate') return (await c.match('index.html')) || fetch(req);
      return (await c.match(req, { ignoreSearch: true })) || fetch(req);
    }),
  );
});
`;
}

export default defineConfig({
  base: './',
  define: { __APP_VERSION__: JSON.stringify(pkg.version) },
  plugins: [securityAndOffline()],
  worker: { format: 'es' },
  build: {
    target: 'es2022',
    sourcemap: false,
    assetsInlineLimit: 0,
  },
  test: {
    include: ['tests/**/*.test.ts'],
    testTimeout: 60_000,
  },
});
