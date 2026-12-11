# 01 — Đặc Tả Yêu Cầu Dự Án (Software Requirements Specification — SRS)

## 1. Mục Tiêu & Bối Cảnh Đồ Án

### 1.1. Mục tiêu kỹ thuật
Xây dựng hệ thống thực nghiệm hoàn chỉnh cho đề tài **"Ứng dụng Mật mã Đường cong Elliptic (ECC) trong Truyền tin Mã hóa Đầu cuối (E2EE) và Chữ ký số"**, đạt đồng thời 4 mục tiêu:
1. **Chứng minh thực tế cơ chế E2EE Zero-Knowledge:** Thiết kế và triển khai ứng dụng nhắn tin thời gian thực trong đó mọi phép toán sinh khóa, trao đổi khóa (ECDH/X25519), mã hóa đối xứng xác thực (AEAD) và ký số (ECDSA/Ed25519) diễn ra hoàn toàn ở phía Client; Server chỉ lưu khóa công khai, Prekey Bundle và chuyển tiếp bản mã.
2. **Đảm bảo đầy đủ 4 trụ cột bảo mật:** Confidentiality (AEAD), Integrity (Auth Tag + Digital Signature), Authentication (Identity Key + Signed Prekey), Non-repudiation (Chữ ký số gắn định danh người gửi).
3. **Kiểm chứng định lượng & đối sánh chuẩn học thuật:** Đối sánh hiệu năng giữa **NIST P-256 (`secp256r1`)** và **Curve25519 (`X25519`/`Ed25519`)**, kiểm thử tương thích chuẩn **PKCS#8 / X.509** với OpenSSL & Web Crypto API, mô phỏng khai thác lỗ hổng mật mã (Tampering, MITM, Invalid Curve, Nonce Reuse), và kiểm thử chịu tải WebSocket bằng **k6**.
4. **Sẵn sàng mở rộng kiến trúc hiện đại:** Thiết kế phân lớp rõ ràng để có thể nâng cấp sang **X3DH + Double Ratchet** (1-1 FS/PCS), **MLS RFC 9420** (chat nhóm $O(\log N)$) và **Hybrid Post-Quantum (`X25519 + ML-KEM`)** ở Phase 2 mà không phải đập bỏ kiến trúc cốt lõi.

### 1.2. Phạm vi dự án (Scope)

| Hạng mục | Phase 1 — MVP Thực Nghiệm (Bắt buộc theo Báo cáo Chương 4) | Phase 2 — Mở Rộng Nghiên Cứu (Tùy chọn nâng cao) |
| :--- | :--- | :--- |
| **Chat E2EE 1-1 Online** | Trao đổi khóa Ephemeral ECDH, mã hóa AEAD, ký số gói tin qua SSE Realtime Zero-Knowledge trên Vercel (`src/app/api/v1/messages/`). | X3DH đầy đủ + Double Ratchet (xoay khóa liên tục mỗi tin nhắn cho FS & PCS). |
| **Chat E2EE khi người nhận Offline** | Prekey Store trên Neon Postgres (`users`, `signed_prekeys`, `one_time_prekeys`), lưu bản mã trên `messages` (`SENT` / `DELIVERED`) và đồng bộ tự động qua SSE khi kết nối lại. | Tích hợp Push Notification không lộ metadata nội dung. |
| **Bộ thuật toán mật mã** | Hỗ trợ chuyển đổi & đo đạc 2 bộ chuẩn: **Curve25519 (`ECC-25519-CHACHA-v1`: X25519 + Ed25519 + ChaCha20-Poly1305, mặc định)** và **NIST P-256 (`ECC-P256-AESGCM-v1`: ECDH + ECDSA RFC 6979 + AES-256-GCM)**. | Đàm phán bảng mã động + Hybrid PQC (**PQXDH / X-Wing: X25519 + ML-KEM-768/1024**). |
| **Chat Nhóm** | Ngoài phạm vi MVP (tập trung tối ưu 1-1 và chứng minh mật mã). | Giao thức **MLS (RFC 9420)** dùng cấu trúc cây **TreeKEM** ($O(\log N)$) + Incremental Join Optimization. |
| **Demo Phòng Thủ & Kiểm Thử Bảo Mật** | Ngăn ổ khóa ẩn trên giao diện Chat cho phép soi thẻ 4 mục bản mã đọc từ Neon DB, xem thời gian đo `ms` thực tế, tải CSV/JSON cho báo cáo, và bấm 2 nút thử cô lập phía Client (`Thử sửa bản mã` & `Thử giả mạo khóa`) mà **không mở cửa hậu trên Server**. | Mô phỏng HNP Lattice Attack (LLL/BKZ) trên biased nonce dạng CVE-2024-31497. |
| **Math & Attack Lab** | Module Python thuần (~100 dòng) minh họa cộng/nhân điểm trên $\mathbb{F}_p$ nhỏ + PoC khôi phục $d_A$ khi lặp nonce ECDSA + kiểm thử tương thích OpenSSL/WebCrypto (`crypto-lab/`). | Trực quan hóa đồ thị điểm đường cong Elliptic trên giao diện web. |
| **Benchmark & Load Testing** | Micro-benchmark 4 phép toán ECC (KeyGen, ECDH, Sign, Verify) + k6 Smoke Test online lên Vercel (20–50 VUs) + k6 Profile A (5.000 VUs, >12.000 msg/s, `< 18 ms`) trên local benchmark target (`src/bench/ws-relay-server.ts`). | Scale-out 10.000 – 50.000 VUs Step-ramp & Soak test 15 phút kèm dashboard Prometheus/Grafana. |

---

## 2. Yêu Cầu Chức Năng (Functional Requirements — FR)

### 2.1. Quản lý định danh & Vòng đời khóa (Client-Side)
- **FR-01 — Đăng ký tối giản 2 ô & Sinh đồng thời 2 bộ khóa (Dual-Suite):** Form đăng ký/đăng nhập tối giản gồm `username` (3–32 ký tự chữ thường/số/`_`) và `password` (≥ 8 ký tự). Khi đăng ký, Client tự sinh đồng thời cả **Curve25519** (`ECC-25519-CHACHA-v1`) và **NIST P-256** (`ECC-P256-AESGCM-v1`) với 4 khóa định danh công khai tách biệt (`ik_25519_sign_pub`, `ik_25519_dh_pub`, `ik_p256_sign_pub`, `ik_p256_dh_pub`), 1 `Signed Prekey` mỗi suite và lô **25 `One-Time Prekeys` cho mỗi suite**, chỉ tải Public Keys + `spkSig` lên Neon Postgres để đổi đường cong tức thì trong cùng cuộc trò chuyện.
- **FR-02 — Lưu trữ khóa (`IndexedDB v2` + Master Wrapping Key) & Xử lý thiết bị mới:** Khóa bí mật chỉ tồn tại ở Client (`IndexedDB ecc_e2ee_keystore_v1` v2): khóa NIST P-256 lưu dạng `CryptoKey (extractable: false)` qua Web Crypto API; toàn bộ khóa riêng Curve25519 (`ikSign`, `ikDh`, `spk`, `opk`) được mã hóa bọc bởi **Master Wrapping Key (`AES-256-GCM extractable: false`, `AAD = ECC-KEYSTORE-WRAP-v1:<userId>`)** trước khi ghi xuống `IndexedDB`. Không truyền Private Key qua mạng hay lưu trong `localStorage`. Nếu đăng nhập lại trên trình duyệt mới chưa có Private Key cục bộ, hiển thị hộp thoại 1 nút *"Tạo khóa mới cho máy này"* (`POST /api/v1/keys/reset`) và tự động cảnh báo đổi mã xác thực phía đối tác.
- **FR-03 — Xác thực phiên & Bảo vệ sở hữu tài nguyên:** Xác thực tài khoản qua mật khẩu băm bằng `bcryptjs` (cost 12) và phiên làm việc `jose` JWT HS256 lưu trong cookie `HttpOnly; Secure; SameSite=Strict`. Mọi thao tác nạp/reset Prekey và truy vấn bản mã kiểm chứng đều kiểm tra quyền sở hữu (`user_id` từ JWT).
- **FR-04 — Mã xác thực cuộc trò chuyện (Safety Number):** Hiển thị chuỗi 60 chữ số (băm SHA-256 của cặp `Identity Public Key`) kèm mã QR trong Ngăn ổ khóa ẩn để đối chiếu ngoài băng.

### 2.2. Truyền tin E2EE & Xử lý Offline
- **FR-05 — Kết nối trực tiếp & Khởi tạo phiên E2EE:** Tìm theo `@username` (danh sách gợi ý `limit <= 100`) → bấm vào đối tác để tự tải `Prekey Bundle` từ Neon Postgres → xác minh chữ ký `IK_B` trên `SPK_B` → kiểm tra PKV / RFC 7748 → sinh `EK_A` → ECDH/X25519 → `HKDF-SHA256`.
- **FR-06 — Gửi & Nhận tin nhắn văn bản E2EE thời gian thực:** Tin nhắn văn bản thuần được mã hóa bằng AEAD kèm AAD, ký số gói tin chuẩn hóa (`Encrypt-then-Sign`), gửi qua `POST /api/v1/messages` và đẩy tức thì tới người nhận qua **SSE (`/api/v1/messages/stream`)**; hiển thị trạng thái 1 dấu tích (đã lưu máy chủ) và 2 dấu tích xanh (đã giao & giải mã). *(Cắt bỏ Reply, Reaction, Typing indicator, Export/Import Key Backup để giữ giao diện tối giản cho môn học.)*
- **FR-07 — Hàng đợi Offline (Encrypted Store-and-Forward):** Nếu người nhận offline, Neon Postgres lưu nguyên gói bản mã vào bảng `messages` (`status = 'SENT'`); ngay khi người nhận kết nối lại SSE (`Last-Event-ID`), Server đẩy tuần tự toàn bộ tin chờ và cập nhật `status = 'DELIVERED'` khi nhận ACK.
- **FR-08 — Tự động bổ sung One-Time Prekeys:** Khi số lượng OPK khả dụng trên Neon Postgres giảm dưới ngưỡng (`< 5`), Client tự động sinh và nạp bù lô **20 OPK** mới qua `POST /api/v1/keys/prekeys`.

### 2.3. Giao Diện Thuyết Trình & Kiểm Chứng Học Thuật
- **FR-09 — Giao diện Chat Dark Minimal & Ngăn ổ khóa ẩn:**
  - Màn hình đăng nhập và trò chuyện 2 cột hiển thị 100% tiếng Việt tự nhiên (không dấu ngoặc đơn `()`, không thuật ngữ phức tạp).
  - Bấm vào icon ổ khóa hoặc bất kỳ tin nhắn nào sẽ trượt mở Ngăn kiểm chứng ẩn (chỉ dùng đúng 5 thuật ngữ cốt lõi: `ECDH`, `ECDSA`, `AES-256`, `NIST P-256`, `Curve25519`), gồm: (1) Thời gian xử lý thực tế `ms` (`ECDH`, `AES-256`, `Chữ ký số`), (2) Thẻ tiếng Việt 4 mục đọc dữ liệu bản mã thật từ Neon DB (`GET /api/v1/messages/audit` kiểm tra BOLA) kèm nút gấp gọn `Xem dữ liệu gốc` JSON, (3) 2 nút kiểm tra cô lập phía Client (`Thử sửa bản mã` & `Thử giả mạo khóa`), và (4) Mã xác thực 60 chữ số + QR.
  - Menu `☰` cung cấp chuyển đổi **Curve25519 / NIST P-256**, tải xuống file **CSV / JSON** bảng số liệu đo thực tế cho Báo cáo, Tạo lại khóa mới và Đăng xuất.
- **FR-10 — Phòng thủ tấn công trong kiểm thử tự động (`tests/`):** Phủ đủ các ca kiểm thử `SEC-01..SEC-05`, `SEC-07` bằng Vitest (Sniffing, 1-bit Tampering, MITM Key Swap, Invalid Curve/Low-Order Point, Replay, Double Public Key Oracle).
- **FR-11 — Crypto Lab CLI/Module (`crypto-lab/`):** Bộ thực nghiệm Python độc lập gồm:
  - Minh họa toán học ECC trên $\mathbb{F}_p$ nhỏ ($p = 17, p = 97$): cộng điểm, nhân đôi điểm, Double-and-Add.
  - PoC khai thác **ECDSA Nonce Reuse (`SEC-06`)** khôi phục chính xác 100% khóa riêng $d_A$.
  - Kiểm thử tương thích định dạng khóa/chữ ký **PKCS#8 & X.509 (PEM/DER)** chéo giữa OpenSSL (`C:\App\Git\mingw64\bin\openssl.exe`), Web Crypto API và Python `cryptography`.

---

## 3. Yêu Cầu Phi Chức Năng (Non-Functional Requirements — NFR)

| Mã | Hạng mục | Chỉ tiêu kỹ thuật bắt buộc (Theo Báo cáo §4.3 & Notebook) |
| :--- | :--- | :--- |
| **NFR-01** | **Mức độ an toàn mật mã** | Tối thiểu 128-bit security strength theo NIST SP 800-57 Rev. 5 (khóa ECC 256-bit, AES-256/ChaCha20 256-bit, SHA-256). |
| **NFR-02** | **Hiệu năng phép toán ECC (Client)** | Cả NIST P-256 và Curve25519/Ed25519 đều đạt `< 0.1 ms` ở tầng native (thực đo Python `cryptography` Windows 11 AMD64: P-256 `0.0158–0.0632 ms` nhờ `ecp_nistz256`, Curve25519 `0.0329–0.0943 ms`, vượt xa RSA-3072 ký `1.5787 ms` / tạo khóa `161.1246 ms`); tách riêng bảng đo Client WebCrypto vs `@noble` và bảng đo Native để tránh so sánh lệch runtime. |
| **NFR-03** | **Khả năng chịu tải & Thời gian thực** | Trên bản deploy Vercel Hobby (`https://ecc-rose.vercel.app`): SSE stream tự reconnect mượt qua mốc `maxDuration = 300s` + k6 Smoke Test (`30 VUs`, `0` lỗi). Trên local benchmark target (`src/bench/ws-relay-server.ts`): **5.000 VUs WebSocket đồng thời**, độ trễ trung bình **< 18 ms** (`p95 < 250 ms`, `p99 < 500 ms`), `socket_errors == 0`. |
| **NFR-04** | **Tài nguyên Server** | Bộ nhớ Server ổn định và gọn nhẹ (`heapUsedMb = 42.20 MB`, `rssMb = 248.95 MB` ở đỉnh 5.002 socket mở do mật mã đẩy hoàn toàn về Client); đóng sạch 100% kết nối sau ramp-down. |
| **NFR-05** | **Giới hạn bảo vệ DoS & Băng thông** | HTTP JSON payload ≤ 1 MB; khung tin nhắn E2EE ≤ 64 KB; phân trang danh sách `max_limit <= 100`; rate limit SQL (bảng `rate_limits`) cho đăng nhập (5 lần/15 phút), đăng ký (5 req/15 phút), lấy Prekey Bundle (30 req/phút), nạp/reset khóa (10 req/phút), gửi tin (120 req/phút). |
| **NFR-06** | **Truyền tải & An toàn web** | TLS qua Vercel HTTPS, HSTS `max-age=31536000; includeSubDomains`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` cho `/api/v1/*`, tắt `X-Powered-By` (`poweredByHeader: false`). *(Strict nonce-based CSP nằm trong lộ trình hardening Phase 2).* |
| **NFR-07** | **Khả năng tương thích chuẩn** | Khóa công khai chuẩn X.509 (`SubjectPublicKeyInfo`), khóa riêng chuẩn `PKCS#8`, chữ ký ECDSA hỗ trợ IEEE P1363 & ASN.1 DER tương thích chéo OpenSSL và Web Crypto API. |
| **NFR-08** | **Quan sát & Kiểm toán (Observability)** | Log sự kiện bảo mật định dạng JSON chuẩn UTC ISO-8601 (`timestamp`, `event_type`, `user_id`, `client_ip`, `status`). Tuyệt đối không ghi plaintext, key, token, mật khẩu vào log. |

---

## 4. Kiến Trúc Công Nghệ Đã Chốt (Vercel Online + Local Benchmark/Lab)

> **Nguyên tắc chọn công nghệ:** Tối giản hạ tầng Cloud còn **1 app Next.js trên Vercel + 1 Neon Postgres** để tránh lỗi cấu hình lúc thuyết trình; giữ toàn bộ thư viện mật mã chuẩn kiểm định kênh bên (`Web Crypto API`, `@noble/curves`, `@noble/ciphers`, Python `cryptography`, OpenSSL, Grafana k6).

| Thành phần | Lựa chọn đã chốt | Ghi chú kỹ thuật |
| :--- | :--- | :--- |
| **Full-Stack Web & Zero-Knowledge API** | **Next.js App Router (TypeScript) trên Vercel Fluid Compute (Node.js 24 LTS)** + **SSE (`/api/v1/messages/stream`)** | Deploy 1 chạm lên Vercel Hobby miễn phí; tránh Edge runtime; SSE tự reconnect kèm `Last-Event-ID` sau `maxDuration = 300s`. |
| **Cơ sở dữ liệu Cloud** | **Neon Postgres** qua Vercel Marketplace (`@neondatabase/serverless`, Parameterized SQL thuần + `schema.sql`, không ORM nặng) | Chỉ 1 biến `DATABASE_URL`; hỗ trợ giao dịch ACID `FOR UPDATE SKIP LOCKED` cho Atomic OPK Pop và bảng `rate_limits` SQL (không dùng file SQLite cục bộ vì Vercel Functions là ephemeral/read-only). |
| **Mật mã phía Client** | **Web Crypto API + IndexedDB v2** (`extractable: false` cho P-256 & **AES-256-GCM Master Wrapping Key**) kết hợp **`@noble/curves` + `@noble/ciphers` + `@noble/hashes`** | Chạy song song cả **Curve25519** (`X25519`/`Ed25519`/`ChaCha20-Poly1305`) và **NIST P-256** (`ECDH`/`ECDSA`/`AES-256-GCM`) kèm đo `performance.now()`. |
| **Crypto Lab & Interop (Local)** | **Python 3.13 (`cryptography`, stdlib `unittest`) + OpenSSL CLI** | Module toán học $\mathbb{F}_p$ thuần Python (`ecc_fp_demo.py`), PoC Nonce Reuse `SEC-06` (`ecdsa_nonce_reuse_poc.py`) và kiểm thử đối chiếu OpenSSL (`C:\App\Git\mingw64\bin\openssl.exe`). |
| **Load Testing** | **Grafana k6 v2.4.0** (`loadtest/smoke-vercel.js` & `loadtest/profile-a-local-5k.js` → `src/bench/ws-relay-server.ts`) | Bắt buộc có Custom Counter `socket_errors` threshold `count == 0` và theo dõi đủ 3 điểm quan sát kết nối. |

---

## 5. Tiêu Chí Nghiệm Thu Tổng Thể (Acceptance Criteria)

Dự án Phase 1 được nghiệm thu hoàn chỉnh khi **tất cả** điều kiện sau đạt 100%:
1. Hai Client (`alice` & `bob`) trao đổi tin nhắn E2EE thành công trên `https://ecc-rose.vercel.app` cả khi **Online** lẫn **Offline** (qua Prekey Store); bảng `messages` trên Neon Postgres chỉ lưu bản mã JSONB, không chứa plaintext.
2. Mọi ca tấn công (`SEC-01..SEC-05`, `SEC-07`: Sniffing, 1-bit Tampering, MITM Key Swap, Invalid Curve/Low-Order Point, Replay, EdDSA Double Pubkey Oracle, Master Wrapping Key) vượt qua 100% kiểm thử Vitest (`17/17`).
3. Module **ECDSA Nonce Reuse PoC** (`ecdsa_nonce_reuse_poc.py`) khôi phục chính xác 100% khóa riêng $d_A$ trên cả $\mathbb{F}_{17}$ lẫn NIST P-256 trong `< 0.1 ms` và đối chứng thành công với **RFC 6979 / Ed25519**.
4. Bộ kiểm thử **OpenSSL ↔ Web Crypto ↔ Python `cryptography`** (`INT-01..04`) vượt qua 100% ở cả 2 định dạng `PKCS#8` và `X.509` (`2/2` `unittest`).
5. Báo cáo **Micro-benchmark** (`benchmark-results.json`) và kiểm thử tải **k6** (`k6-results.json`, đỉnh `5.002` socket mở, `avg RTT = 4.75 ms`, `socket_errors = 0`) được thực thi và lưu bằng chứng đầy đủ.
