# Nhật Ký Tiến Độ Dự Án (Project Progress & Milestone Handoff)

## Mốc Hiện Tại: Hoàn Thành Toàn Bộ Nâng Cấp, Đo Tải k6 & Đồng Bộ 3 Google Docs (2026-12-11)

### 1. Các mô-đun đã hoàn thành & mục đích kỹ thuật

| Phân hệ | Tệp tin chính | Mục đích kỹ thuật |
| :--- | :--- | :--- |
| **Cấu hình gốc** | `package.json`, `next.config.ts`, `tsconfig.json`, `vercel.ts`, `vitest.config.ts`, `postcss.config.mjs` | Cấu hình Next.js `15.5.29` App Router (Node.js 24 LTS), Tailwind CSS v4, TypeScript strict (`noImplicitAny`), security headers (`X-Frame-Options: DENY`, HSTS, `nosniff`, `Referrer-Policy`, `Permissions-Policy`), và `no-store` cho `/api/v1/*`. |
| **Giao thức chung** | `src/lib/protocol/schemas.ts` | Schema Zod kiểm tra nghiêm ngặt `RegisterRequest`, `LoginRequest`, `KeyResetRequest`, `PrekeyRefillRequest`, `E2eeEnvelope` (15 trường, `≤ 64 KB`), `AckMessageRequest` và giới hạn HTTP (`≤ 1 MB`) / phân trang (`MAX_PAGE_LIMIT = 100`). |
| **Lõi mật mã ECC & Keystore v2** | `src/lib/crypto/{encoding,p256-adapter,curve25519-adapter,keygen,protocol,safety-number,keystore,keystore-wrap,telemetry,types}.ts` | Song song 2 bộ chuẩn: **Curve25519 (`X25519` Clamping + All-Zero check, `Ed25519` sealed KeyPair chống `arXiv:2308.15009`, `ChaCha20-Poly1305`)** và **NIST P-256 (`PKV SP 800-56A` bằng `BigInt`, Low-S ECDSA, `AES-256-GCM`, `extractable: false`)**; `HKDF-SHA256`, tiền tố độ dài `AAD` (`ECC-CHAT-AAD-v1`), **Encrypt-then-Sign**, **Verify-before-Decrypt**, `ReplayGuard`, mã xác thực 60 chữ số + QR, đo `performance.now()` (`ms`), và `IndexedDB v2` bọc khóa Curve25519 bằng **Master Wrapping Key (`AES-256-GCM extractable: false`)**. |
| **Server Zero-Knowledge & Neon** | `src/lib/server/{jsend,auth,rate-limit,request-guard,audit-log}.ts`, `src/lib/server/db/{schema.sql,client,users-repo,messages-repo}.ts`, `src/app/api/v1/**` | 13 Route Handlers (`auth/*`, `users/*`, `keys/*`, `messages/*`, `health`) dùng `@neondatabase/serverless` khởi tạo lười `getSql()` (`DATABASE_URL ?? POSTGRES_URL`, timeout `8000 ms`) + `ensureSchema()` (5 bảng PostgreSQL), 100% SQL tham số hóa, `bcryptjs` (cost 12), `jose` JWT cookie `HttpOnly; SameSite=Strict`, Atomic OPK Pop (`FOR UPDATE SKIP LOCKED`), BOLA protection, rate limiting SQL, và log UTC ISO-8601 JSON. |
| **Giao diện Web Demo** | `src/app/{layout,page,globals.css}`, `src/features/{auth/AuthScreen,chat/*,security-drawer/SecurityDrawer,settings-menu/SettingsDrawer,shared/helpers}` | Giao diện Dark Minimal 2 cột (`#0B141A` / `#111B21` / `#005C4B`), SSE realtime (`maxDuration = 300s`, `Last-Event-ID`), hộp thoại tạo khóa máy mới + cảnh báo đổi mã xác thực, Ngăn ổ khóa ẩn (đúng 5 thuật ngữ: `ECDH`, `ECDSA`, `AES-256`, `NIST P-256`, `Curve25519`), thẻ 4 mục DB + `Xem dữ liệu gốc`, 2 nút thử cô lập (`Thử sửa bản mã`, `Thử giả mạo khóa`), và Menu `☰` (đổi đường cong, xuất CSV/JSON). |
| **Phòng Lab Python & Kiểm thử tải** | `crypto-lab/{ecc_fp_demo,ecdsa_nonce_reuse_poc,test_interop_openssl,benchmark_ecc}.py`, `src/bench/ws-relay-server.ts`, `loadtest/{profile-a-local-5k,smoke-vercel}.js` | Minh họa $\mathbb{F}_{17}$ (`d_A=5, d_B=7 → (10,11)`) & $\mathbb{F}_{97}$, PoC Nonce Reuse `SEC-06` ($\mathbb{F}_{17}$ + P-256), OpenSSL/WebCrypto/Python Interop (`INT-01..04`), Micro-benchmark (`docs/benchmark-results.json`), và Grafana `k6` (`docs/k6-results.json`). |
| **Bộ tài liệu & Cẩm nang bảo vệ** | `README.md`, `docs/{01..08}-*.md` | Đồng bộ đầy đủ 40 nguồn tham khảo, bổ sung `08-REPORT-AND-PRESENTATION-GUIDE.md` cho nhóm 3 thành viên kèm **Cẩm nang Quay & Chụp Demo A→Z (`alice` / `bob`)**, đồng thời thêm tab `"Bản đồng bộ Web Vercel"` vào cả 3 file Google Docs. |

---

### 2. Kết Quả Kiểm Chứng Đã Chạy Thực Tế

- **Production Live trên Vercel (`https://ecc-rose.vercel.app`):** Deploy xanh (`Ready`), xác minh chat 2 trình duyệt (`nguyen` & `khang`) với 2 dấu tích xanh và kiểm tra Neon Console bảng `messages` (`5` bản ghi `DELIVERED`, `iv` & `sig` duy nhất, `ECC-25519-CHACHA-v1`, `0%` plaintext).
- **TypeScript (`npm run typecheck`):** Pass — 0 lỗi (`tsc --noEmit`).
- **Vitest (`npm test`):** Pass `3` tệp / `17/17` kịch bản (`tests/crypto-security.test.ts` `11/11` bao gồm Master Wrapping Key `extractable: false`, `tests/api-security.test.ts` `4/4` bao gồm kiểm tra `$1..$N` SQL placeholders, `tests/ui-vocabulary.test.ts` `2/2`).
- **Production Build (`npm run build`):** Pass — Next.js `15.5.29` biên dịch sạch toàn bộ `15` route.
- **Python Cross-Library Interop (`unittest`):** Pass `2/2` (`INT-01..04` OpenSSL `C:\App\Git\mingw64\bin\openssl.exe` ↔ WebCrypto/`@noble` ↔ Python `cryptography`).
- **Pure-Python Math & PoC Nonce Reuse:** `ecc_fp_demo.py` xác nhận `2G=(6,3), 3G=(10,6), 19G=O, S=(10,11)`; `ecdsa_nonce_reuse_poc.py` khôi phục `k=6, d_A=5` trên $\mathbb{F}_{17}$ và P-256 trong **`0.0367 ms`**.

---

### 3. Số Liệu Benchmark Vi Mô & Grafana k6 Thực Đo

> Cấu hình máy đo: Windows 11 AMD64, `AMD Ryzen 5 5500`, `15.8 GB RAM`, Node `v24.15.0`, Python `3.13.15`, Grafana `k6 v2.4.0`.

- **Thuật toán bất đối xứng (`docs/benchmark-results.json`):**
  - **Curve25519 / Ed25519:** KeyGen `0.0338 ms` | ECDH `0.0329 ms` | Sign `0.0334 ms` | Verify `0.0943 ms` | PubKey `32 B` | Sig `64 B`.
  - **NIST P-256:** KeyGen `0.0158 ms` | ECDH `0.0440 ms` | Sign `0.0241 ms` | Verify `0.0632 ms` | PubKey `65 B` raw (`33 B` nén) | Sig `71 B` DER (`64 B` P1363).
  - **RSA-3072:** KeyGen `161.1246 ms` | Sign `1.5787 ms` | Verify `0.0411 ms` | PubKey `422 B` | Sig `384 B`.
- **Chịu tải WebSocket 5.000 VUs Local (`docs/k6-results.json`):**
  - Attempted `ws_sessions` = **`6.734`** | Accepted Upgrades HTTP 101 = **`6.734` (`100%`)** | Peak Active Sockets = **`5.002`** (sau test = **`0`**).
  - Gói tin chuyển tiếp: **`1.357.253`** (`0` lỗi socket, `0` gói lỗi cấu trúc), `avg RTT = 4.76 ms` (`p95 = 31 ms`, `p99 = 62 ms`), `ws_connecting p95 = 31.98 ms`, Server RAM `42.20 MB` heap (`248.95 MB` RSS).
- **Smoke Test Vercel Online (`https://ecc-rose.vercel.app`, 30 VUs):**
  - `424/424` requests HTTP 200 JSend (`0.00%` lỗi, `socket_errors = 0`), `med = 498.13 ms`, `avg = 626.65 ms`, `p(90) = 543.73 ms`, `p(95) = 1.731,22 ms` (vượt ngưỡng `1500 ms` ở p95 do cold-start xuyên vùng `iad1`).

---

### 4. Việc Tiếp Theo Của Nhóm 3 Thành Viên

1. **Chờ ~1 phút để Vercel hoàn tất build lại từ commit mới nhất**, mở `https://ecc-rose.vercel.app` và kiểm tra hoạt động trơn tru.
2. **Thực hành kịch bản Demo & Quay chụp theo `docs/08-REPORT-AND-PRESENTATION-GUIDE.md` (hoặc tab `"Bản đồng bộ Web Vercel"` trên 3 Google Docs):** Tạo cặp tài khoản sạch `alice` / `bob`, chụp đủ 10 hình (`Hinh_01..Hinh_10`) và quay 1 video dự phòng ~2p30–3p.
3. **Hoàn thiện Báo cáo 4 Chương & Bộ Slide 14+3 theo đúng 1 bộ số liệu duy nhất** trước buổi bảo vệ.
