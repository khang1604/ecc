# 06 — Lộ Trình Triển Khai, Hướng Phát Triển Hậu Lượng Tử (PQC) & Tài Liệu Tham Khảo

## 1. Lộ Trình Triển Khai Theo Milestone

### Phase 1 — MVP Thực Nghiệm Đạt Chuẩn Báo Cáo Đồ Án (Đã Triển Khai Online Trên Vercel)
- **M1 — Khởi tạo & Đặc tả (Hoàn thành):** Bộ tài liệu kỹ thuật `docs/01` đến `docs/08`, `README.md`, `AGENTS.md`.
- **M1.5 — Đồng bộ kiến trúc Vercel & Giao diện tối giản (Hoàn thành):** Chốt thiết kế **Next.js App Router (Node.js 24 Fluid Compute) + Neon Postgres (`@neondatabase/serverless`) + SSE Realtime**, giao diện chat Dark Minimal 2 cột, Ngăn ổ khóa ẩn (5 thuật ngữ cốt lõi) và quy tắc ngôn từ tự nhiên.
- **M2 — Khởi tạo Next.js, Provision Neon Postgres & Lõi Mật Mã (`src/lib/crypto/`) (Hoàn thành):**
  - Cài đặt dependencies tối giản, kết nối **Neon Postgres** qua Vercel Marketplace (`DATABASE_URL` / `POSTGRES_URL`), khởi tạo `schema.sql` 5 bảng tự động qua `ensureSchema()`.
  - Xây dựng `curve25519-adapter.ts` (`X25519` + `Ed25519` + `ChaCha20-Poly1305`), `p256-adapter.ts` (`ECDH` + `ECDSA` + `AES-256-GCM`), `protocol.ts` & `keygen.ts` (kèm bộ đo `performance.now()`), `keystore.ts` + `keystore-wrap.ts` (`IndexedDB v2`: P-256 `extractable: false` + **AES-256-GCM Master Wrapping Key `extractable: false`** cho Curve25519), và pass **17/17** Vitest (`SEC-01..SEC-05`, `SEC-07`, API BOLA, UI Vocabulary).
- **M3 — Zero-Knowledge API, SSE Realtime & Deploy Online Trên Vercel (Hoàn thành):**
  - Hoàn thiện 13 Route Handlers `/api/v1/*` (`bcryptjs` + `jose` JWT `HttpOnly`, Atomic OPK Pop, SQL Rate Limit, gửi/nhận/ACK, `/messages/audit` BOLA, `/messages/stream` SSE) và deploy live tại **`https://ecc-rose.vercel.app`** kèm xác minh dữ liệu Neon Postgres.
- **M4 — Giao Diện Chat Tối Giản & Xuất Dữ Liệu Thuyết Trình (`src/features/`) (Hoàn thành):**
  - Hoàn thiện màn hình Đăng nhập/Tạo tài khoản kép (`Curve25519` + `NIST P-256`), hộp thoại máy mới trống khóa, Chat 2 cột (Online/Offline, 1/2 dấu tích), Ngăn ổ khóa ẩn (thời gian `ms`, thẻ 4 mục bản ghi Neon DB + nút `Xem dữ liệu gốc`, 2 nút thử cô lập `Thử sửa bản mã` & `Thử giả mạo khóa`, Mã xác thực 60 chữ số + QR) và Menu `☰` (đổi đường cong, tải CSV/JSON).
- **M5 — Phòng Lab Python (`crypto-lab/`), OpenSSL Interop & Kiểm Thử Tải k6 (`loadtest/`) (Hoàn thành):**
  - `crypto-lab/ecc_fp_demo.py`: minh họa cộng/nhân điểm ECC trên $\mathbb{F}_{17}$ (`d_A=5, d_B=7 → (10,11)`) & $\mathbb{F}_{97}$.
  - `crypto-lab/ecdsa_nonce_reuse_poc.py`: PoC khai thác **ECDSA Nonce Reuse (`SEC-06`)** trên $\mathbb{F}_{17}$ & NIST P-256 (`0.0367 ms`) + đối chứng **RFC 6979 / Ed25519**.
  - `crypto-lab/test_interop_openssl.py` (`unittest`): kiểm thử tương thích chéo **OpenSSL ↔ Web Crypto ↔ Python** (`INT-01..04`, `2/2 OK`) và `benchmark_ecc.py` (`docs/benchmark-results.json`).
  - Thực thi `loadtest/profile-a-local-5k.js` (`5.002` socket mở, `avg RTT = 4.75 ms`, `socket_errors = 0`) & `loadtest/smoke-vercel.js` lên `https://ecc-rose.vercel.app`, lưu tại `docs/k6-results.json`.

---

## 2. Kiến Trúc Mở Rộng Phase 2 (Nghiên Cứu Nâng Cao Từ Notebook)

Sau khi hoàn thành MVP, kiến trúc phân lớp của dự án cho phép nâng cấp tuần tự theo 3 trục chuẩn hóa quốc tế:

### 2.1. Forward Secrecy & Post-Compromise Security Liên Tục (X3DH + Double Ratchet)
- Mở rộng bước bắt tay Prekey hiện tại lên **X3DH** đầy đủ (4 phép toán ECDH: `DH1(IK_A, SPK_B)`, `DH2(EK_A, IK_B)`, `DH3(EK_A, SPK_B)`, `DH4(EK_A, OPK_B)`).
- Tích hợp **Double Ratchet** (DH Ratchet + Symmetric-Key Ratchet) để xoay khóa cho từng tin nhắn, tự động phục hồi an ninh sau thỏa hiệp (**Post-Compromise Security — PCS**).

### 2.2. Chat Nhóm Quy Mô Lớn Với MLS (IETF RFC 9420)
- Khắc phục nút thắt $O(N)$ của mô hình bắt tay từng đôi (Signal Pairwise) bằng cấu trúc cây nhị phân mật mã **TreeKEM**, giảm độ phức tạp cập nhật khóa nhóm và băng thông xuống **$O(\log_2 N)$**.
- Tách bạch rõ vai trò **Authentication Service (AS)** và **Delivery Service (DS)**; quản lý giao tiếp theo từng kỷ nguyên (**Epoch**) kèm cơ chế **Incremental Join Optimization** giúp thành viên mới tham gia nhóm đạt độ trễ khởi tạo `< 150 ms`.

### 2.3. Chống Máy Tính Lượng Tử: Mật Mã Lai (Hybrid Post-Quantum Cryptography)
Nhằm phòng ngừa mô hình tấn công **"Thu thập ngay, giải mã sau" (Harvest-Now-Decrypt-Later — HNDL)** trước thuật toán Shor trên máy tính lượng tử quy mô lớn (CRQC):
- **Khởi tạo phiên đôi (PQXDH / X-Wing):** Kết hợp khóa cổ điển **X25519** với thuật toán đóng gói khóa dựa trên lưới **ML-KEM-1024 / ML-KEM-768 (FIPS 203 — CRYSTALS-Kyber)**:
  $$(ct_{\text{PQ}}, SS_{\text{PQ}}) = \text{ML-KEM.Encaps}(PK_{\text{PQ}})$$
  $$\text{SK} = \text{HKDF-Extract}(\text{salt}, DH_1 \parallel DH_2 \parallel DH_3 \parallel DH_4 \parallel SS_{\text{PQ}})$$
- **Đánh đổi kỹ thuật cần lưu ý khi triển khai PQC (từ số liệu thực nghiệm Notebook):**
  - Tốc độ CPU của ML-KEM trên x86-64 AVX2 rất nhanh (~28–65 µs, nhanh hơn X25519 ~100 µs), nhưng **kích thước dữ liệu truyền tăng mạnh**: khóa công khai ML-KEM-768 dài **1.184 bytes** (gấp 37 lần X25519 32 bytes), bản mã ML-KEM-1024 dài **1.568 bytes**.
  - Trong nhóm MLS 1.000 thành viên ($\log_2(1000) \approx 10$ tầng), gói `Commit` tăng từ ~320 bytes (X25519) lên ~12 KB (ML-KEM-768), dịch chuyển điểm nghẽn từ CPU sang băng thông mạng và tail latency `p99`.
- **Đàm phán bảng mã đối xứng động (Dynamic Cipher Negotiation):** Tự động chọn **AES-256-GCM** trên thiết bị có AES-NI / ARMv8 Crypto Extensions (~6.4 GB/s) và tự chuyển sang **XChaCha20-Poly1305** (192-bit nonce, constant-time ARX) trên thiết bị chạy phần mềm thuần.

### 2.4. Gia Cố Bảo Mật Ứng Dụng & Trình Duyệt (AppSec Hardening)
- **Strict Nonce-based Content Security Policy (CSP):** Bổ sung Next.js Middleware sinh nonce CSP động cho mỗi HTTP response để chặn triệt để kịch bản XSS nội tuyến không cần `'unsafe-inline'`.
- **Key Rotation Định Kỳ & Argon2id:** Tự động xoay `Signed Prekey` theo chu kỳ 7–30 ngày và cân nhắc nâng cấp băm mật khẩu lên Argon2id nếu triển khai trên máy chủ container chuyên dụng.

---

## 3. Tài Liệu Tham Khảo Chuẩn Học Thuật

Danh mục đầy đủ **40 tài liệu tham khảo uy tín** (lọc từ 112 nguồn trong Gemini Notebook), được gắn nhãn phân loại rõ ràng giữa **nguồn cốt lõi đã dùng trong Báo cáo & MVP**, **nguồn mở rộng Phase 2/PQC**, và **nguồn kỹ thuật bổ trợ**, được quản lý tập trung tại:
- [07-REFERENCES.md](07-REFERENCES.md)
