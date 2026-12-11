# Project Rules & Engineering Conventions (`ecc-e2ee-chat`)

> Local project rules for AI agents and contributors working on `ecc-e2ee-chat`. Global security boundaries and coding standards always apply alongside these domain-specific invariants.

## 1. Repository Boundaries & Modularity
- Keep the repository root clean: only core configuration files (`README.md`, `AGENTS.md`, `.gitignore`, `.env.example`, `package.json`, `tsconfig.json`, `next.config.ts`, `vercel.ts`) and top-level domain folders (`src/`, `tests/`, `docs/`, `crypto-lab/`, `loadtest/`).
- Never mix domain responsibilities across directories:
  - `src/app/api/` & `src/lib/server/` MUST remain strictly **Zero-Knowledge** (Node.js 24 LTS on Vercel Fluid Compute — never use `runtime = 'edge'`; no plaintext message storage, no private key handling, no decryption capability). Always initialize Neon Postgres lazily via `getSql()` using `@neondatabase/serverless` parameterized SQL with zero ORM or JavaScript `Proxy` wrappers.
  - `src/lib/crypto/` & `src/features/` handle all client-side cryptography, key lifecycle, and UI rendering (simultaneous Dual-Suite Curve25519 + NIST P-256 key generation on registration, IndexedDB storage, PKV, Scalar Clamping, HKDF-SHA256, AEAD + AAD, Verify-before-Decrypt, per-message `ms` timing telemetry, CSV/JSON export, and client-isolated tamper/MITM checks).
  - `crypto-lab/` isolates pure-Python $\mathbb{F}_p$ math demos, ECDSA Nonce Reuse PoCs, OpenSSL (`C:\App\Git\mingw64\bin\openssl.exe`) ↔ Web Crypto ↔ Python `cryptography` interop tests, and micro-benchmarks. **Never import `crypto-lab/` educational primitives into `src/` production paths.**
  - `loadtest/` holds Grafana k6 scripts (`profile-a-local-5k.js` targeting `src/bench/ws-relay-server.ts` and `smoke-vercel.js`) with threshold configurations.

## 2. Mandatory Cryptographic Invariants
- **No Custom Production Crypto:** Production E2EE paths (`src/lib/crypto/`, `src/lib/server/`) MUST use vetted, constant-time cryptographic libraries (`Web Crypto API`, `node:crypto`, `@noble/curves`, `@noble/ciphers`, `@noble/hashes`, Python `cryptography`). Pure-Python curve arithmetic is restricted strictly to `crypto-lab/` for mathematical demonstration.
- **Public Key Validation (PKV):**
  - **NIST P-256 (`secp256r1`):** Validate incoming peer public keys per NIST SP 800-56A (not point at infinity, coordinates in `[0, p-1]`, satisfies $y^2 \equiv x^3 - 3x + b \pmod p$). Reject invalid points immediately.
  - **Curve25519 / X25519 (`RFC 7748`):** Enforce scalar clamping, accept non-canonical field values reduced mod $2^{255}-19$, and reject all-zero shared secrets resulting from low-order points.
- **Nonce & Signature Discipline:**
  - **ECDSA:** MUST use deterministic nonces (`RFC 6979` HMAC-DRBG) or hedged signatures. Never use weak PRNGs, truncated hashes narrower than curve order $n$ (preventing CVE-2024-31497 class HNP bias), or custom nonce generators.
  - **Ed25519 (`RFC 8032`):** Signing interfaces MUST bind the public key inextricably to the private keypair (or re-derive it internally) to prevent Double Public Key Signing Function Oracle attacks (`arXiv:2308.15009`).
  - **AEAD (`AES-256-GCM` / `ChaCha20-Poly1305` / `XChaCha20-Poly1305`):** Never reuse an `(key, iv/nonce)` pair. Rotate session keys well before $2^{32}$ messages for 96-bit nonces. Always bind canonical envelope metadata (`version`, `cipher_suite`, `sender_id`, `recipient_id`, `message_id`, `ephemeral_pubkey`, `prekey_id`) into AAD.
- **Key Separation:** Never reuse the same keypair for both key agreement (ECDH) and digital signatures (ECDSA/Ed25519). Separate Identity Key, Signed Prekey, One-Time Prekeys, and Ephemeral Keys.
- **Client Key Storage:** Store private keys non-extractable where supported (`Web Crypto API` `extractable: false` in IndexedDB); never persist raw private keys in `localStorage` or plaintext logs.

## 3. Application Security & API Standards
- **API Envelope:** All REST endpoints MUST return JSend format (`{"success": true, "data": ..., "message": ...}` or `{"success": false, "error": {"code": "...", "message": "...", "details": null}}`).
- **Input Validation & Bounds:** Validate all REST, SSE, and benchmark WebSocket payloads with strict schema validation (Zod / Pydantic). Cap HTTP JSON bodies at `<= 1 MB`, E2EE message frames at `<= 64 KB`, and list pagination at `max_limit <= 100`.
- **Auth & BOLA Protection:** Authenticate all protected REST/SSE/WS endpoints via short-lived JWT/session tokens (`HttpOnly; Secure; SameSite=Strict` cookies). Derive `sender_id` and `user_id` strictly from the verified session on the server—never trust client-supplied identity for authorization, prekey mutation, or audit queries (`GET /api/v1/messages/audit`).
- **Rate Limiting & Timeouts:** Enforce SQL-backed rate limits (`rate_limits` table on Neon Postgres) on registration, authentication, prekey fetching (preventing One-Time Prekey exhaustion DoS), and message delivery. Configure explicit timeouts on all HTTP handlers, SSE streams, and DB queries.
- **Audit Logging:** Log security events (auth failures, rate-limit blocks, key resets, prekey depletion) in structured UTC ISO-8601 JSON. NEVER log plaintext messages, private keys, shared secrets, tokens, or passwords.

## 4. Code & Documentation Standards
- **Language Policy:** All code, identifiers, comments, docstrings, commit messages, and rules MUST be in English. Project specification docs in `docs/` and user-facing academic documentation remain in Vietnamese with exact English technical terms.
- **Testing:** Follow Arrange-Act-Assert (AAA). Every cryptographic flow must have unit tests (happy path + tamper/invalid-key/replay failure cases) and cross-library interop tests (`PKCS#8` / `X.509` with OpenSSL and Web Crypto API).
- **k6 Load Testing:** Always define explicit custom `socket_errors` Counter with `count == 0` threshold and close sockets cleanly to prevent silent exit-code-0 false passes.

## 5. UI Copy & Defense Vocabulary Rule
- **Main Login & Chat Screens:** Use 100% natural everyday Vietnamese messaging labels with **zero parentheses `()`** and zero technical abbreviations.
- **Hidden Lock Security Drawer & `☰` Settings Menu:** Restrict visible technical terminology strictly to the **5 core project terms**: `ECDH`, `ECDSA`, `AES-256`, `NIST P-256`, `Curve25519`. Never surface deep internal terms or codes (`HKDF`, `AAD`, `Poly1305`, `XChaCha20`, `Ed25519`, `TOFU`, `OPK`, `Prekey`, `IndexedDB`, `Zero-Knowledge`, `Verify-before-Decrypt`, `SEC-02/03`, `ERR_*`) in user-facing UI labels—while strictly enforcing all of those cryptographic protections in the underlying TypeScript engine.
- **Server DB Proof Card:** Present encrypted server records inside the Lock Drawer as a clean 4-item Vietnamese card (`Đường cong`, `Bản mã lưu trên máy chủ`, `Chữ ký số`, `Trạng thái`) paired with a collapsible `Xem dữ liệu gốc` toggle for raw JSON inspection.
