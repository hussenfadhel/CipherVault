# CipherVault

Encrypt any text with a passphrase only you know, and keep the result anywhere:
Telegram, WhatsApp, GitHub, Google Drive, email or a notes app. Without the passphrase,
the encrypted message is unreadable, and any change to it is detected.

- **AES-256-GCM** authenticated encryption, key derived with **Argon2id**
- Fresh random salt and nonce for every message, so identical inputs never match
- Strictly validated, versioned format: a single Base64 string with no prefix (the version is stored inside it)
- **Fully offline**: no accounts, servers, analytics or telemetry; the page is forbidden
  from making network connections by its Content-Security-Policy
- Installable on Windows, macOS, Linux, Android and iOS as a Progressive Web App

**Open the app:** https://hussenfadhel.github.io/CipherVault/ (then choose *Install* in your browser to use it offline).

See [docs/SECURITY.md](docs/SECURITY.md) for the full cryptographic specification,
threat model, parameters and migration strategy.

## Using it

| Screen | What it does |
| ------ | ------------ |
| Home | Overview, and shortcuts to encrypt or decrypt |
| Encrypt | Text + passphrase (entered twice) → encrypted message. Copy it or save it as a `.txt` file |
| Decrypt | Paste or open a message (checked as you paste), enter the passphrase, view or copy the text |
| Settings | Theme, key-derivation strength, clipboard auto-clear, auto-hide of decrypted text, clear-on-hide |
| About & Security | How it works, parameters, what it does and does not protect against |

> **There is no passphrase recovery.** If you forget it, the message cannot be decrypted by anyone, including you.

## Development

Requires Node.js 22.12 or newer.

```powershell
npm install
```

```powershell
npm run dev
```

```powershell
npm test
```

```powershell
npm run build
```

```powershell
npm run preview
```

`npm run build` type-checks, then writes a static site to `dist/` (about 120 KB in total)
with the security policy and offline service worker included. `npm run preview` serves
that build at http://localhost:4173.

The dev server (`npm run dev`) omits the Content-Security-Policy and service worker,
because Vite's hot reload needs a network connection to the dev server.

## Deploying and installing

`dist/` is a plain static site with relative paths, so it can be hosted anywhere over
HTTPS (GitHub Pages, Netlify, Cloudflare Pages, any web server), including in a
sub-folder. Open it once and choose **Install** in the browser; from then on it runs
offline as an app. HTTPS (or `localhost`) is required: browsers only expose the Web
Crypto API and service workers in secure contexts.

If you control the server's headers, also send the same policy as an HTTP
`Content-Security-Policy` header with `frame-ancestors 'none'` added (a `<meta>` tag
cannot set that directive).

## Project layout

```
src/crypto/     format.ts   message format, strict parser, bounds
                cipher.ts   encrypt / decrypt / inspect (Argon2id + AES-GCM)
                encoding.ts canonical Base64
                worker.ts   runs each operation in a disposable Web Worker
                client.ts   UI-side wrapper around the worker
src/ui/         screens, settings, passphrase-strength estimate, clipboard handling
tests/          known-answer tests, frozen v1 vector, tamper and validation tests
docs/           SECURITY.md
```

## Dependencies

One runtime dependency, pinned to an exact version: `hash-wasm` (Argon2id).
AES-GCM and randomness come from the browser's built-in Web Crypto API.
Build tooling: Vite, TypeScript, Vitest.
