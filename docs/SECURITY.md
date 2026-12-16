# CipherVault security design

This document specifies the cryptography, the message format, the threat model and
the plan for future format versions. The implementation lives in `src/crypto/`;
the tests in `tests/crypto.test.ts` enforce what is written here.

## 1. Primitives

| Purpose            | Choice                                   | Implementation |
| ------------------ | ---------------------------------------- | -------------- |
| Encryption         | AES-256-GCM, 96-bit nonce, 128-bit tag   | Web Crypto API (`crypto.subtle`), i.e. the browser's native, audited implementation |
| Key derivation     | Argon2id v1.3 (RFC 9106), 32-byte output | [`hash-wasm`](https://github.com/Daninet/hash-wasm) 4.13.0 (WebAssembly build of the reference algorithm) |
| Randomness         | `crypto.getRandomValues` (CSPRNG)        | Web Crypto API |

No cryptographic algorithm is implemented by hand. The only local "codec" is Base64,
which is a transport encoding and has no security role.

Known-answer tests check both primitives against published vectors (the Argon2
reference implementation's Argon2id vector and NIST GCM test case 14), and an
independent implementation (Python `argon2-cffi` + `cryptography`) has decrypted
the committed v1 test vector.

## 2. Encryption procedure (format v1)

1. `salt` ← 16 random bytes; `nonce` ← 12 random bytes. Both are new for every message.
2. `pw` ← UTF-8 bytes of the passphrase after Unicode **NFC** normalization.
   The passphrase is not trimmed or otherwise changed.
3. `key` ← Argon2id(`pw`, `salt`, m, t, p, length = 32).
4. `header` ← the 37-byte header (below), which includes m, t, p, salt and nonce.
5. `ciphertext ‖ tag` ← AES-256-GCM-Encrypt(`key`, `nonce`, plaintext UTF-8, AAD = `header`).
6. Output `Base64(header ‖ ciphertext ‖ tag)`, with no text prefix.

Decryption reverses this. The plaintext is returned **only** if GCM tag verification
succeeds; Web Crypto never releases unauthenticated plaintext. A wrong passphrase and
a modified message produce the same error, because GCM cannot distinguish them.

**Nonce uniqueness.** Because every message has a fresh random salt, every message is
encrypted under a different key. Each key encrypts exactly one message, so a nonce can
never repeat under the same key. The random 96-bit nonce is an additional safeguard.

## 3. Message format v1

Text form: standard Base64 (RFC 4648 §4 alphabet), without padding and without any
text prefix. The format version is the first byte of the binary envelope, so every v1
message begins with `AQEB` (bytes `01 01 01`: version 1, AES-256-GCM, Argon2id).

CipherVault 1.0.0 wrote messages as `CipherVault:v1:` + Base64. That prefix is no
longer written, but it is still accepted when reading, so those messages decrypt
unchanged. A prefix naming any other version is rejected with `UNSUPPORTED_VERSION`. Whitespace and line breaks anywhere in the message are ignored when
reading, because messengers and editors may wrap long lines.

Binary envelope (big-endian):

| Offset | Size | Field                | v1 value |
| -----: | ---: | -------------------- | -------- |
| 0      | 1    | format version       | `0x01` |
| 1      | 1    | AEAD algorithm       | `0x01` = AES-256-GCM |
| 2      | 1    | KDF algorithm        | `0x01` = Argon2id v1.3 |
| 3      | 4    | KDF memory, KiB      | uint32 |
| 7      | 1    | KDF iterations       | uint8 |
| 8      | 1    | KDF parallelism      | uint8 |
| 9      | 16   | salt                 | random |
| 25     | 12   | nonce                | random |
| 37     | n    | ciphertext           | |
| 37+n   | 16   | authentication tag   | |

Bytes 0–36 are the header and are authenticated as AAD. Logically this is the
JSON-like payload `{version, algorithm, kdf, kdfParams, salt, nonce, ciphertext, tag}`,
serialized as a fixed binary record so messages stay short.

**Why standard Base64 rather than Base64URL?** Base64URL uses `_`, which Telegram
(`__italic__`) and WhatsApp (`_italic_`) treat as formatting. A message containing a
matching pair could be silently reformatted and corrupted. The standard alphabet
`A–Z a–z 0–9 + /` contains no messenger formatting characters.

### Strict validation (before any key derivation)

A message is rejected, without running Argon2, if any of these hold:

- a legacy `CipherVault:vN:` prefix names a version other than 1 (`UNSUPPORTED_VERSION`);
- the Base64 has characters outside the alphabet, padding, length ≡ 1 (mod 4), or
  non-zero trailing bits (non-canonical);
- it is shorter than header + tag (53 bytes), or the ciphertext exceeds 1 MiB;
- the version byte is not 1, or differs from a legacy prefix's version;
- an algorithm identifier is unknown;
- KDF parameters are outside the accepted bounds:

| Parameter   | Min    | Max      | Why |
| ----------- | ------ | -------- | --- |
| memory      | 19 MiB | 1 GiB    | min refuses weak/downgraded messages; max stops a crafted message from exhausting device memory |
| iterations  | 1      | 10       | bounds CPU time |
| parallelism | 1      | 8        | |

### Cost presets for new messages

| Preset      | Memory  | Iterations | Lanes | Basis |
| ----------- | ------- | ---------- | ----- | ----- |
| Compatible  | 19 MiB  | 2          | 1     | OWASP minimum for Argon2id |
| **Standard** (default) | 64 MiB | 3 | 4 | RFC 9106 §4, second recommended option |
| Strong      | 256 MiB | 4          | 4     | |

The browser build of Argon2 is single-threaded, so lanes add no speed-up in-browser,
but the value is part of the algorithm and is recorded so other implementations
reproduce the same key.

## 4. Migration strategy

1. **Parameters are per message.** KDF cost lives in each header, so raising the
   default preset never requires a new format version and never breaks old messages.
2. **Readers support every published version forever.** A future v2 adds a new
   parser branch keyed by the version byte (the first byte of the envelope); the v1
   branch is never removed. Unknown versions fail as a format error that tells the user
   the message may come from a newer CipherVault, never as a misleading
   "wrong passphrase". The legacy `CipherVault:v1:` text prefix stays readable.
3. **Writers always emit the newest version.** There is no option to write old versions.
4. **Re-encryption is user-driven.** When a message decrypts successfully but used
   lighter settings than the user's current preset, the Decrypt screen suggests
   re-encrypting it. Nothing is changed automatically.
5. **Every version has a frozen test vector.** `tests/crypto.test.ts` contains a v1
   message with fixed salt and nonce that must decrypt, and re-encrypt byte-for-byte,
   on every build. A v2 must add its own vector and keep v1's.
6. **When to bump the version:** any change to the header layout, algorithm, encoding,
   AAD coverage or plaintext framing (for example adding length-hiding padding or
   switching to XChaCha20-Poly1305). Candidate v2 improvements: plaintext padding to
   hide exact length; optional compression before encryption (only with care, since
   compression can leak information about the plaintext).

## 5. Threat model

**Protects against** anyone who obtains the encrypted text but not the passphrase:
messaging services, cloud storage providers, people with access to a repository or
backup, and network observers. Modifications, truncation and corruption are detected.

**Does not protect against:**

- **Weak passphrases.** Argon2id makes each guess expensive, but cannot rescue a
  guessable passphrase. The app estimates strength conservatively and, by default,
  refuses weak passphrases.
- **A compromised device.** Malware, keyloggers, malicious browser extensions or screen
  capture can observe the passphrase or plaintext.
- **Loss of the passphrase.** There is no recovery mechanism by design.
- **Length.** Ciphertext length equals plaintext length (in UTF-8 bytes) plus 53 bytes.
- **Metadata.** Where and when you store a message is visible to that service.
- **Compromised delivery of the app itself.** Serve it from a host you trust, ideally
  install it once as a PWA, and keep the source auditable.

## 6. Privacy controls

- No accounts, backend, analytics, telemetry, ads or third-party requests.
- Production builds ship a Content-Security-Policy with `connect-src 'none'`, so the
  page cannot open any network connection (fetch, XHR, WebSocket, beacon), plus
  `default-src 'none'`, `form-action 'none'`, `base-uri 'none'`, `object-src 'none'`.
  `'wasm-unsafe-eval'` is allowed only so the Argon2 WebAssembly module can compile.
- The service worker caches only the app's own files and ignores cross-origin requests.
- `spellcheck="false"` on every text field (some browsers send spell-check text to
  cloud services), `translate="no"`, and `referrer: no-referrer`.
- Only display preferences are stored (localStorage). Never passphrases, plaintext or
  ciphertext.

## 7. Memory handling (honest limits)

What CipherVault does:

- Overwrites passphrase bytes, derived key bytes and plaintext byte buffers with zeros
  as soon as they are no longer needed.
- Imports the AES key as **non-extractable**, so script cannot read it back.
- Runs each operation in a new Web Worker and terminates it afterwards, releasing the
  worker's whole WebAssembly heap (where Argon2 processed the passphrase).
- Clears input fields on request (with confirmation), optionally after each operation,
  after a timeout, or when the app is hidden; best-effort clipboard clearing.

What it **cannot** guarantee: JavaScript strings (the text-field contents) are
immutable and managed by the browser's garbage collector, which may keep copies until
the memory is reused. The browser, OS, swap file or crash dumps may also hold copies.
CipherVault therefore does not claim that memory is securely erased.
