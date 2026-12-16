# CipherVault security

## Reporting a vulnerability

Please report security problems privately through GitHub:
**Security → Report a vulnerability** on this repository
(<https://github.com/hussenfadhel/CipherVault/security/advisories/new>).
Do not open a public issue for a vulnerability.

---

This document specifies the cryptography, the message formats, the threat model,
the security review of the application and the plan for future versions. The
implementation lives in `src/crypto/`; `tests/crypto.test.ts` enforces what is
written here; `tools/reference_decrypt.py` is an independent implementation.

## 1. Primitives

| Purpose | Choice | Implementation |
| ------- | ------ | -------------- |
| Cipher | AES-256-GCM (96-bit nonce, 128-bit tag) | Web Crypto API (browser-native) |
| Cipher | XChaCha20-Poly1305 (192-bit nonce) | `@noble/ciphers` 2.5.0 (audited, pure JS) |
| Cipher | ChaCha20-Poly1305 (RFC 8439) | `@noble/ciphers` |
| Cipher | AES-256-GCM-SIV (RFC 8452) | `@noble/ciphers` |
| Cipher | Cascade: XChaCha20-Poly1305 inside AES-256-GCM, independent keys | both of the above |
| Password KDF | Argon2id v1.3 (RFC 9106), 32-byte output | `hash-wasm` 4.13.0 (WebAssembly) |
| Key separation | HKDF-SHA-256 (RFC 5869) | Web Crypto API |
| Randomness | `crypto.getRandomValues` | Web Crypto API |

No cryptographic algorithm is implemented by hand. Known-answer tests check Argon2id
(reference vector), AES-GCM (NIST test case 14) and ChaCha20-Poly1305 (against
Node/OpenSSL). Frozen vectors for every cipher are decrypted by
`tools/reference_decrypt.py`, which uses unrelated libraries (OpenSSL via `cryptography`,
libsodium via PyNaCl, `argon2-cffi`).

## 2. Format v2 (current): no visible header

Text form: standard Base64 (RFC 4648 alphabet `A–Z a–z 0–9 + /`), no padding, no prefix.

```
salt (16) ‖ nonce (24) ‖ commitment (16) ‖ ciphertext ‖ tag (16; 32 for cascade)
```

Every byte is random or pseudorandom. The message does not record the cipher, the
Argon2id preset, the padding mode or the format version.

### Encryption

1. `salt` ← 16 random bytes, `nonce` ← 24 random bytes (new for every message).
2. `ikm` ← Argon2id(NFC(passphrase), salt, preset) — 32 bytes.
3. `commit` ← HKDF-SHA-256(ikm, salt, `"CipherVault/v2/<cipher>/<preset>/commit"`, 16).
4. `key1` (and `key2` for cascade) ← HKDF-SHA-256(ikm, salt, `"CipherVault/v2/<cipher>/<preset>/key1"`, 32).
5. `inner` ← UTF-8(text) ‖ `0x80` ‖ `0x00`… (ISO/IEC 7816-4 padding; at least the `0x80`).
6. `body` ← AEAD(key, nonce, inner, AAD = salt ‖ nonce ‖ commit). 12-byte-nonce ciphers
   use the first 12 bytes of the nonce.
7. Output Base64(salt ‖ nonce ‖ commit ‖ body).

### Decryption (trial)

For each preset (the user's default first, then standard, compatible, strong):
derive `ikm` (one Argon2id run), then for each cipher compare its HKDF commitment with
the stored one in constant time. On a match, derive the key(s) and open the AEAD.

- No commitment matches → `AUTH_FAILED` (wrong passphrase, or not a CipherVault message).
- A commitment matches but the AEAD fails → `TAMPERED` (right passphrase, modified message).

### Properties

- **Algorithm hiding.** Without the passphrase, a message is indistinguishable from
  random bytes of the same length; with padding enabled, all ciphers give identical sizes.
- **Key commitment.** A message cannot be valid under two keys (no "invisible
  salamanders"/partitioning attacks): the commitment binds cipher, preset and key.
- **Key separation.** Each cipher, preset and purpose has its own HKDF-derived key; one
  key is never used with two algorithms.
- **Nonce uniqueness.** Each message has a fresh random salt, therefore a fresh key, and a
  fresh random nonce. A key encrypts exactly one message, so nonce reuse is impossible.
- **No DoS by crafted input.** Argon2id parameters come from three fixed presets, not
  from the message, so a message cannot request excessive memory or time.

### Sizes

`size = 56 + text bytes + 1 + 16` (plus 16 for cascade), in bytes; Base64 adds a third.
Padding modes round the total to multiples of 192/768/3072 bytes, which are exactly
256/1,024/4,096 characters. The Encrypt screen shows the exact size for every option.

### Presets (frozen; never change their values)

| Preset | Memory | Passes | Lanes | Basis |
| ------ | ------ | ------ | ----- | ----- |
| Compatible | 19 MiB | 2 | 1 | OWASP minimum |
| **Standard** (default) | 64 MiB | 3 | 4 | RFC 9106 §4 |
| Strong | 256 MiB | 4 | 4 | |

## 3. Format v1 (legacy, read-only)

Written by versions 1.0.0–1.1.0: Base64 (optionally prefixed `CipherVault:v1:`) of a
visible 37-byte header `01 01 01 ‖ memory u32 ‖ passes u8 ‖ lanes u8 ‖ salt 16 ‖ nonce 12`
followed by AES-256-GCM ciphertext and tag, with the header as AAD. Accepted Argon2id
bounds: 19 MiB–1 GiB, 1–10 passes, 1–8 lanes (checked before any key derivation).
Still decrypted; never written. The app suggests re-encrypting v1 messages.

## 4. Migration strategy

1. Readers support every published format forever; v1 and v2 each have frozen vectors.
2. Writers emit only the newest format.
3. Because v2 has no visible version, a future v3 is detected by trial as well (its own
   HKDF domain string, e.g. `CipherVault/v3/…`). Trial order: v1 shape check, then v2,
   then newer formats.
4. Preset values and HKDF labels are part of the format and must never change. A new
   cost level is a *new* preset id, appended to the trial list.
5. Re-encryption is user-driven: after decrypting a v1 message, or one with a weaker preset
   than the current default, the app suggests re-encrypting it.

## 5. Security review: issues found and how they were addressed

| # | Issue | Risk | Resolution |
| - | ----- | ---- | ---------- |
| 1 | v1 header showed cipher and Argon2 cost in clear | Reveals what was used | Format v2: no visible header; trial decryption |
| 2 | Ciphertext length reveals text length | Traffic analysis of short secrets | Optional padding to 256 / 1,024 / 4,096 characters |
| 3 | AES-GCM/ChaCha are not key-committing | Multi-key / partitioning attacks once several ciphers exist | HKDF commitment checked before decryption |
| 4 | Same key could be used with different ciphers | Cross-algorithm interaction | HKDF key separation per cipher/preset/purpose |
| 5 | v1 message could request up to 1 GiB / 10 passes | Device freeze from a crafted message | v2 uses fixed presets only; v1 bounds kept |
| 6 | Weak, human-chosen passphrases | Offline guessing | Strength meter, weak passphrases blocked by default, 77-bit word generator |
| 7 | Typos when choosing a passphrase | Permanent data loss | Confirmation field, Caps Lock warning, leading/trailing-space warning |
| 8 | **Browser restored plaintext into fields on reload / Back** (found in testing) | Secret text reappears for the next person | All fields wiped on load, `pageshow` and `pagehide` |
| 9 | Clickjacking (GitHub Pages cannot send `frame-ancestors`) | UI redress | App stays hidden unless top-level; framed copy shows only a link |
| 10 | DOM-based XSS | Theft of passphrase/plaintext | No HTML-string sinks; CSP `require-trusted-types-for 'script'`; one policy allowing same-origin script URLs only |
| 11 | Data exfiltration by injected code | Leak of secrets | CSP `default-src 'none'`, `connect-src 'none'`, `form-action 'none'`, `base-uri 'none'` |
| 12 | Stale files cached by the service worker | Mixed-version app offline | Install fetches with `cache: 'reload'`; per-build cache name |
| 13 | Supply chain (npm, GitHub Actions) | Malicious build | Exact version pins + lockfile; `npm ci --ignore-scripts`; `npm audit signatures`; `npm audit`; Actions pinned to commit SHAs; least-privilege tokens; Dependabot |
| 14 | Repository tampering | Malicious deploy | Secret scanning + push protection, Dependabot alerts, CodeQL, no force-push / deletion of `master`, private vulnerability reporting |
| 15 | Clipboard history / cloud clipboard | Copies outside the app | Clipboard auto-clear; warning shown next to decrypted text |
| 16 | Spell-check / translation services | Text sent to cloud | `spellcheck=false`, `translate=no`, `autocorrect/autocapitalize off` |
| 17 | Shoulder surfing / unattended screen | Plaintext exposure | Passphrases masked, decrypted text auto-hides, optional clear-on-hide |
| 18 | Loss of the website | Messages unrecoverable | Open specification + `tools/reference_decrypt.py` |

### Residual risks (cannot be solved by an app)

- **A compromised device** (malware, keyloggers, malicious extensions) sees what you type.
- **A compromised host or GitHub account** could serve a modified app. Mitigations:
  enable two-factor authentication on the GitHub account, install the app once as a PWA,
  and keep the source auditable. Subresource Integrity would not help here, because an
  attacker who controls the host also controls the page that declares the hashes.
- **Brute force** against a weak passphrase. Lockouts are impossible offline: anyone with
  the message can guess as fast as their hardware allows. Argon2id makes each guess cost
  64 MiB of memory and real time; only passphrase strength gives real protection.
- **Pure-JavaScript ciphers** (`@noble/ciphers`) are not guaranteed constant-time. Timing
  side channels require an attacker measuring the user's own device during decryption;
  AES-256-GCM uses the browser's native constant-time implementation.
- **Algorithm hiding is not secrecy of the design.** The source code is public
  (Kerckhoffs's principle); security never depends on hiding which ciphers exist, only on
  the passphrase.
- **Lost passphrase** means lost data, by design.

## 6. Privacy controls

- No accounts, backend, analytics, telemetry, ads or third-party requests.
- Production Content-Security-Policy: `default-src 'none'; script-src 'self' 'wasm-unsafe-eval';
  worker-src 'self'; style-src 'self'; img-src 'self'; manifest-src 'self'; connect-src 'none';
  form-action 'none'; base-uri 'none'; object-src 'none'; require-trusted-types-for 'script';
  trusted-types ciphervault`.
- The service worker caches only the app's own files and ignores cross-origin requests.
- Only display and default preferences are stored (localStorage). Never passphrases,
  plaintext or ciphertext.

## 7. Memory handling (honest limits)

CipherVault overwrites passphrase bytes, Argon2 output, HKDF keys and plaintext byte
buffers with zeros after use; imports Web Crypto keys as non-extractable; and runs every
operation in a new Web Worker that is terminated afterwards, releasing its WebAssembly
heap. JavaScript cannot guarantee erasure: strings (text-field contents) are immutable
and garbage-collected, and the browser, OS, swap or crash dumps may hold copies.
CipherVault therefore does not claim that memory is securely erased.
