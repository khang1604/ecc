# Nhật Ký Tiến Độ Dự Án (Project Progress & Milestone Handoff)

## Mốc Hiện Tại: Hoàn Thành M2 → M5 & Sẵn Sàng Push GitHub / Deploy Vercel (2026-12-11)

### 1. Các mô-đun đã hoàn thành & mục đích kỹ thuật

| Phân hệ | Tệp tin chính | Mục đích kỹ thuật |
| :--- | :--- | :--- |
| **Cấu hình gốc** | `package.json`, `next.config.ts`, `tsconfig.json`, `vercel.ts`, `vitest.config.ts`, `postcss.config.mjs` | Cấu hình Next.js 15 App Router (Node.js 24 LTS), Tailwind CSS v4, TypeScript strict (`noImplicitAny`), security headers, và header `no-store` cho `/api/v1/*`. |
| **Giao thức chung** | `src/lib/protocol/schemas.ts` | Schema Zod kiểm tra nghiêm ngặt `RegisterRequest`, `LoginRequest`, `KeyResetRequest`, `PrekeyRefillRequest`, `E2eeEnvelope` (≤ 64 KB), `AckMessageRequest` và giới hạn kích thước HTTP (≤ 1 MB) / phân trang (`MAX_PAGE_LIMIT = 100`). |
| **Lõi mật mã ECC** | `src/lib/crypto/{encoding,p256-adapter,curve25519-adapter,keygen,protocol,safety-number,keystore,telemetry,types}.ts` | Song song 2 bộ chuẩn: **Curve25519 (`X25519` Clamping + All-Zero check, `Ed25519` sealed KeyPair chống `arXiv:2308.15009`, `ChaCha20-Poly1305`)** và **NIST P-256 (`PKV SP 800-56A` bằng `BigInt`, Low-S ECDSA, `AES-256-GCM`, `extractable: false`)**; `HKDF-SHA256`, `AAD` chuẩn hóa, **Encrypt-then-Sign**, **Verify-before-Decrypt**, `ReplayGuard`, mã xác thực 60 chữ số + QR, bộ đo `performance.now()` (`ms`), mô phỏng cô lập tại trình duyệt, và lưu trữ `IndexedDB`. |
| **Server Zero-Knowledge & Neon** | `src/lib/server/{jsend,auth,rate-limit,request-guard,audit-log}.ts`, `src/lib/server/db/{schema.sql,client,users-repo,messages-repo}.ts`, `src/app/api/v1/**` | 13 Route Handlers (`auth/register`, `auth/login`, `auth/logout`, `auth/me`, `users`, `users/[userId]/prekey-bundle`, `keys/prekeys`, `keys/reset`, `messages`, `messages/ack`, `messages/audit`, `messages/stream` SSE, `health`) sử dụng `@neondatabase/serverless` khởi tạo lười `getSql()` + `ensureSchema()` (5 bảng PostgreSQL), truy vấn SQL tham số hóa, `bcryptjs` (cost 12), `jose` JWT cookie `HttpOnly; SameSite=Strict`, Atomic OPK Pop (`FOR UPDATE SKIP LOCKED`), bảo vệ BOLA/IDOR, rate limiting bằng SQL và log kiểm toán UTC ISO-8601 JSON. |
| **Giao diện Web Demo** | `src/app/{layout,page,globals.css}`, `src/features/{auth/AuthScreen,chat/*,security-drawer/SecurityDrawer,settings-menu/SettingsDrawer,shared/helpers}` | Giao diện Dark Minimal 2 cột (`#0B141A` / `#111B21` / `#005C4B`), font `IBM Plex Sans` + `JetBrains Mono`, 100% icon SVG `lucide-react`, hỗ trợ SSE realtime + đồng bộ tin ngoại tuyến, hộp thoại tạo khóa cho thiết bị mới + cảnh báo đổi mã xác thực, Ngăn ổ khóa ẩn (chỉ 5 thuật ngữ: `ECDH`, `ECDSA`, `AES-256`, `NIST P-256`, `Curve25519`), thẻ dữ liệu máy chủ 4 mục + `Xem dữ liệu gốc`, 2 nút kiểm tra an toàn cô lập, và Menu `☰` đổi đường cong / tải CSV & JSON. |
| **Phòng Lab Python & Kiểm thử tải** | `crypto-lab/{ecc_fp_demo,ecdsa_nonce_reuse_poc,test_interop_openssl,benchmark_ecc}.py`, `src/bench/ws-relay-server.ts`, `loadtest/{profile-a-local-5k,smoke-vercel}.js` | Mô phỏng toán học $\mathbb{F}_{17}$ / $\mathbb{F}_{97}$, PoC khai thác `SEC-06` ECDSA Nonce Reuse, kiểm thử tương thích chéo OpenSSL ↔ Node WebCrypto/`@noble` ↔ Python `cryptography` (`INT-01..INT-04`), micro-benchmark so sánh RSA-3072 vs ECC, và script Grafana k6 (có `socket_errors` threshold `count == 0`). |

---

### 2. Kết Quả Kiểm Chứng Đã Chạy Thực Tế

- **TypeScript (`npm run typecheck`):** Pass — 0 lỗi (`tsc --noEmit`).
- **Vitest (`npm test`):** Pass `3` tệp / `16/16` kịch bản (`tests/crypto-security.test.ts` `10/10` cho `SEC-01..SEC-05`, `SEC-07`, vector RFC 7748, mã 60 chữ số đối xứng; `tests/api-security.test.ts` `4/4` cho JSend `401`, BOLA `403`, payload > 64 KB `413`, rate limit `429`; `tests/ui-vocabulary.test.ts` `2/2` kiểm soát từ vựng UI và dấu `()`).
- **Production Build (`npm run build`):** Pass — Next.js `15.5.29` biên dịch sạch toàn bộ `15` route (`/` First Load JS = `140 kB`, route bundle `37.4 kB`), không lỗi khi thiếu `DATABASE_URL` ở build time.
- **Python Cross-Library Interop (`python -m unittest discover -s crypto-lab -p "test_*.py" -v`):** Pass `2/2` (`INT-01..INT-04` xác minh chữ ký, PKCS#8/SPKI, DER ↔ P1363, ECDH, HKDF-SHA256 và AEAD giữa OpenSSL `C:\App\Git\mingw64\bin\openssl.exe`, Node WebCrypto/`@noble`, và Python `cryptography`).
- **Pure-Python Math & PoC Nonce Reuse (`ecc_fp_demo.py`, `ecdsa_nonce_reuse_poc.py`):** Pass — chứng minh ECDH & ECDSA trên $\mathbb{F}_{17}, \mathbb{F}_{97}$ và khôi phục khóa bí mật NIST P-256 từ nonce $k$ lặp lại trong **`0.0439 ms`** (`SEC-06`), đồng thời xác nhận RFC 6979 / Ed25519 không lặp nonce.

---

### 3. Bảng Số Liệu Micro-Benchmark Thực Nghiệm (Phục Vụ Báo Cáo Chương 4)

> Đo trên Windows 11 (`AMD64 Family 25 Model 80`), Python `3.13.15` + `cryptography`, 1.000 vòng lặp (RSA-3072 KeyGen 30 vòng, RSA Sign 200 vòng), dữ liệu gốc tại `docs/benchmark-results.json`.

#### 3.1. Thuật toán bất đối xứng (ECC vs RSA-3072 cùng mức an toàn ~128-bit)

| Thuật toán | KeyGen trung bình | ECDH trung bình | Sign trung bình | Verify trung bình | Kích thước Khóa công khai | Kích thước Chữ ký |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Curve25519 / Ed25519** | `0.0338 ms` | `0.0329 ms` | `0.0334 ms` | `0.0943 ms` | `32 bytes` | `64 bytes` |
| **NIST P-256 (`secp256r1`)** | `0.0158 ms` | `0.0440 ms` | `0.0241 ms` | `0.0632 ms` | `65 bytes` raw / `91 bytes` SPKI | `71 bytes` DER (`64 B` P1363) |
| **RSA-3072** | `161.1246 ms` | — | `1.5787 ms` | `0.0411 ms` | `422 bytes` SPKI | `384 bytes` |

#### 3.2. Thuật toán mã hóa xác thực AEAD (1.000 vòng mỗi mức tải)

| Kích thước tin | AES-256-GCM (`mean_ms` / Băng thông) | ChaCha20-Poly1305 (`mean_ms` / Băng thông) |
| :--- | :---: | :---: |
| **64 B** | `0.0012 ms` (`50.86 MB/s`) | `0.0012 ms` (`50.86 MB/s`) |
| **1 KB** | `0.0015 ms` (`651.04 MB/s`) | `0.0017 ms` (`574.45 MB/s`) |
| **16 KB** | `0.0047 ms` (`3324.47 MB/s`) | `0.0073 ms` (`2140.41 MB/s`) |

---

### 4. Bước Tiếp Theo Ưu Tiên & Rủi Ro Còn Tồn Tại

1. **Push mã nguồn lên GitHub (`https://github.com/khang1604/ecc.git`):** Chờ xác nhận của người dùng để chạy `git push -u origin main`.
2. **Import & Deploy trên Vercel + Neon Postgres:** Import repo GitHub trên Vercel Dashboard → vào tab **Storage** thêm **Neon Postgres** (tự cấp `DATABASE_URL`) → thêm biến `JWT_SECRET` (chuỗi ngẫu nhiên ≥ 32 ký tự) → bấm **Deploy** (5 bảng SQL tự khởi tạo khi có request đầu tiên).
3. **Kiểm thử thực tế trên URL Vercel thật & Tải trọng k6:** Chạy thử nghiệm 2 trình duyệt Online/Offline trên Vercel để thu thập thêm số liệu telemetry trình duyệt (CSV/JSON), và cài đặt `k6` CLI để chạy `loadtest/profile-a-local-5k.js` & `loadtest/smoke-vercel.js` trên môi trường đo tải độc lập.
