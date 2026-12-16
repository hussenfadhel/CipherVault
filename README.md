# CipherVault

Encrypt any text with a passphrase only you know, and keep the result anywhere:
Telegram, WhatsApp, GitHub, Google Drive, email or a notes app. Without the passphrase,
the encrypted message is unreadable, and any change to it is detected.

- Choice of authenticated ciphers: **AES-256-GCM**, **XChaCha20-Poly1305**, **ChaCha20-Poly1305**,
  **AES-256-GCM-SIV**, a **cascade** of AES-256-GCM + XChaCha20-Poly1305, or **random** per message
- Key derived with **Argon2id** (three strength levels), separated per cipher with HKDF
- **Nothing in the message reveals what was used**: no header, no prefix; the cipher and
  settings are found by trial when decrypting
- Optional fixed output sizes (256 / 1,024 / 4,096 characters) to hide the text length;
  the exact output size of every option is shown before encrypting
- Fresh random salt and nonce for every message, so identical inputs never match
- Built-in 7-word passphrase generator (77 bits)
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
| Encrypt | Text + passphrase (entered twice, or generated) + options (cipher, key strength, output size, each with its resulting size) → encrypted message. Copy it or save it as a `.txt` file |
| Decrypt | Paste or open a message, enter the passphrase; the cipher and settings are detected automatically. Tells a wrong passphrase apart from a modified message |
| Settings | Theme, default cipher / key strength / output size, clipboard auto-clear, auto-hide of decrypted text, clear-on-hide |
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

`npm run build` type-checks, then writes a static site to `dist/` (about 200 KB in total)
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
src/crypto/     v2.ts       current format: ciphers, commitment, padding, trial decryption
                kdf.ts      Argon2id presets, HKDF, helpers
                format.ts   legacy v1 format, strict parser, bounds
                cipher.ts   public API: encrypt / decrypt / inspect
                encoding.ts canonical Base64
                worker.ts   runs each operation in a disposable Web Worker
                client.ts   UI-side wrapper around the worker
src/ui/         screens, settings, passphrase-strength estimate, clipboard handling
tests/          known-answer tests, frozen v1 + v2 vectors, tamper, size and validation tests
tools/          reference_decrypt.py: independent Python decryptor (works without the website)
docs/           SECURITY.md: specification, threat model, security review, how to report issues
```

## Dependencies

Runtime dependencies, pinned to exact versions: `hash-wasm` (Argon2id), `@noble/ciphers`
(ChaCha20/XChaCha20-Poly1305, AES-GCM-SIV; audited), `@scure/bip39` (word list for the
generator only). AES-GCM, HKDF and randomness come from the browser's Web Crypto API.
CI installs with `npm ci --ignore-scripts`, verifies registry signatures and runs `npm audit`.
Build tooling: Vite, TypeScript, Vitest.
