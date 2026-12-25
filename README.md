# AE Fancy Address Generator

**English:** README.md · **Русский:** [README.ru.md](README.ru.md)

A static web page for generating vanity **æternity** cryptocurrency addresses (`ak_...` and `sk_...`) directly in the browser.
Ready for **GitHub Pages** with zero build step and zero external dependencies.

## Features

- **GPU Acceleration (WebGPU)**: built-in WGSL compute shader implementing `SHA-512`, `Ed25519` (8-bit fixed-base Niels table — 32 additions per key, unrolled `fe_mul` and 55-mul `fe_sq`, Montgomery batch inversion, double-buffered `ping-pong` pipeline), `O(log N)` binary search over 256-bit public key ranges, a fast `mod 58²` suffix pre-filter, 4× faster radix `58²` `Base58` encoding, and an `O(1)` 2-character bucket index for dictionaries. Automatically falls back to multi-threaded CPU Web Workers (`15 × 17-bit` `Float64` + radix `58⁴` `Base58`).
- **Every Result Verified**: all candidate matches returned by the GPU are re-derived and verified on the CPU before display.
- **Accurate ETA Before Start**: computes real Base58 probability accounting for the `ak_` first-character distribution (`~49.4%` of addresses start with `2`, `~0.89%` for any other character `3..z`) combined with the measured throughput of your GPU/CPU.
- **Flexible Pattern Modes**:
  - **By parts**: prefix, substring (middle), and suffix
  - **English Word Dictionary (including NSFW / profanity 18+)**: filtered for the Base58 alphabet (excluding `0`, `O`, `I`, `l`), with an `After ak_?` mode (`ak_2word`, up to ×55 faster!)
  - **Mask**: `*`, `?`, `#` (digits `1–9`), `@` (Base58 letters)
  - **RegExp**: JavaScript regular expressions (executed on CPU Web Workers)
- **EN / RU Interface**: automatically detects language from the browser settings, with a manual switcher in the header.
- **Output & Export**: single address or list (`N` items or until stopped), `ak_` — `sk_` pairs, masked secret keys, match highlighting, one-click copy, and **TXT / CSV / JSON** export.
- **100% Local & Offline-Safe**: no key ever leaves your browser.

## Key Format

- `ak_` — `ak_` + `Base58Check(pubkey32)` (Ed25519 public key)
- `sk_` — `sk_` + `Base58Check(seed32)` (standard 32-byte `AccountSecretKey`, compatible with `@aeternity/aepp-sdk` v14+ and Superhero Wallet)
- Checksum: first 4 bytes of `SHA256(SHA256(payload))`.

## Deploying to GitHub Pages

1. Push the repository contents to GitHub.
2. Open **Settings → Pages**.
3. Select the `main` branch and `/ (root)` folder → **Save**.

## Verifying Cryptography

```bash
node tests/verify-crypto.mjs
```

The test suite cross-checks `SHA-256`, `SHA-512`, `Ed25519` (RFC 8032 vectors + random keys), `BatchGenerator`, the exact 10-limb WGSL `GF(2^255 - 19)` arithmetic, `Base58Check` (`ak_` / `sk_`) encoding, and prefix/suffix filters against Node.js `node:crypto`.
