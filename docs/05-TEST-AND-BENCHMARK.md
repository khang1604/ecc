# 05 — Kế Hoạch Kiểm Thử Bảo Mật, Tương Thích & Đánh Giá Hiệu Năng

Tài liệu này cụ thể hóa toàn bộ kịch bản kiểm thử ở **Báo cáo §4.2 – §4.3** và mở rộng thêm các tiêu chuẩn kiểm chứng định lượng từ các nguồn học thuật trong Notebook.

---

## 1. Bộ Kiểm Thử Bảo Mật & Phòng Thủ (Security Verification Suite)

Mỗi kịch bản được tổ chức theo cấu trúc **Arrange – Act – Assert (AAA)** với điều kiện đạt/không đạt rõ ràng:

| Mã | Tên kịch bản | Bước mô phỏng (Act) | Kết quả kỳ vọng (Assert — Pass Criteria) |
| :--- | :--- | :--- | :--- |
| **SEC-01** | **Nghe lén đường truyền (Sniffing / Zero-Knowledge)** | Alice gửi 10 tin nhắn chứa chuỗi nhận diện (`"SECRET_MARKER_01"`) tới Bob; đọc toàn bộ bản ghi bảng `messages` trên Neon Postgres qua `/api/v1/messages/audit` và payload mạng. | 0% xuất hiện plaintext trên Server hoặc trên dây mạng; chỉ tồn tại trường `ciphertext` ngẫu nhiên (cùng 1 plaintext gửi 2 lần cho ra 2 ciphertext hoàn toàn khác nhau do IV/EK mới). |
| **SEC-02** | **Chỉnh sửa 1 bit dữ liệu (Tampering — Báo cáo §4.2 KB1)** | Server/Proxy cố tình đảo đúng **1 bit** lần lượt ở: (a) `ciphertext`, (b) `iv`, (c) `auth_tag`, (d) `sender_id` (thuộc AAD). | Ở cả 4 trường hợp: bước xác minh chữ ký số ECDSA/Ed25519 thất bại trước (Verify-before-Decrypt); kể cả khi giả định bỏ qua chữ ký để kiểm tra độc lập tầng AEAD, quá trình giải mã AES-GCM / ChaCha20-Poly1305 vẫn báo lỗi tag và từ chối gói tin. |
| **SEC-03** | **Tấn công giả mạo MITM (Key Swap)** | Server độc hại thay `spk_pub_B` trong `PrekeyBundle` bằng khóa công khai của kẻ tấn công nhưng giữ nguyên `ik_pub_B`, hoặc thay `ephemeral_pubkey` trong gói tin đã ký. | Client Alice phát hiện sai chữ ký `spk_sig_B` và hủy bắt tay ngay lập tức; Client Bob phát hiện sai chữ ký gói tin và từ chối giải mã. |
| **SEC-04** | **Tấn công đường cong không hợp lệ & Nhóm con nhỏ** | (a) Gửi tọa độ $(x^*, y^*)$ không thỏa $y^2 \equiv x^3 - 3x + b \pmod p$ vào bước ECDH P-256.<br>(b) Gửi điểm bậc nhỏ (order 1, 2, 4, 8) vào bước X25519. | (a) Lớp PKV trả lỗi `ERR_INVALID_CURVE_POINT` trước khi thực hiện nhân vô hướng.<br>(b) X25519 phát hiện Shared Secret toàn `0x00` và trả lỗi `ERR_LOW_ORDER_POINT`. |
| **SEC-05** | **Phát lại gói tin (Replay Attack)** | Server hoặc kẻ nghe lén gửi lại nguyên vẹn một gói tin hợp lệ mà Bob đã giải mã thành công trước đó. | Client Bob phát hiện `message_id` trùng trong `seen_message_ids` và loại bỏ gói tin (`ERR_REPLAY_DETECTED`). |
| **SEC-06** | **Thực nghiệm khai thác ECDSA Nonce Reuse (Báo cáo §4.2 KB2)** | Trong `crypto-lab/ecdsa_nonce_reuse_poc.py`: Phần 1 kiểm chứng trên $\mathbb{F}_{17}$ (`n=19, d_A=5, k=6, z1=10, z2=4`); Phần 2 ký 2 thông điệp bằng cùng nonce $k$ trên NIST P-256 và khôi phục $k, d_A$. | Khôi phục chính xác **100%** $k$ và $d_A$ trên cả $\mathbb{F}_{17}$ lẫn NIST P-256 trong **`0.0367 ms`** (`< 10 ms`); đối chứng **RFC 6979 / Ed25519** cho ra $r_1 \neq r_2$. |
| **SEC-07** | **Phòng thủ Double Public Key Oracle (Ed25519) & Master Wrapping Key** | Kiểm tra `Curve25519` chặn `pubKey` lệch trong `signWithEd25519KeyPair`, vector RFC 7748, và **Master Wrapping Key (`AES-256-GCM extractable: false`, `IndexedDB v2`)**. | `100%` pass trong Vitest (`17/17` bài test xanh trên 3 tệp). |

---

## 2. Kiểm Thử Tương Thích Chuẩn (Cross-Library Interoperability — Báo cáo §4.2 KB3)

Kiểm chứng khả năng trao đổi khóa, mã hóa và xác minh chữ ký chéo giữa **3 nền tảng**: **OpenSSL CLI (`C:\App\Git\mingw64\bin\openssl.exe`)**, **Web Crypto API (Browser/Node)**, và **Python `cryptography`**:

| Bài kiểm thử | Chiều kiểm chứng | Định dạng chuẩn hóa | Tiêu chí đạt |
| :--- | :--- | :--- | :--- |
| **INT-01** | OpenSSL sinh khóa P-256 → Import vào Web Crypto & Python | Private: `PKCS#8` (PEM/DER)<br>Public: `X.509 SPKI` (PEM/DER) | Import thành công không lỗi; tọa độ khóa công khai khớp byte-by-byte. |
| **INT-02** | Web Crypto ký ECDSA P-256 → OpenSSL & Python xác minh (và ngược lại) | Chuyển đổi chuẩn hóa **IEEE P1363 (64B raw `r\|\|s`) ↔ ASN.1 DER** | Xác minh hợp lệ 100% ở cả hai chiều. |
| **INT-03** | Python sinh X25519/Ed25519 → Node/Browser xác minh & tính ECDH chung | `PKCS#8` / `SPKI` và Raw 32-byte (RFC 7748 / RFC 8032 test vectors) | Shared Secret 32-byte và chữ ký 64-byte khớp tuyệt đối 100% với vector kiểm thử chuẩn RFC 7748 & RFC 8032. |
| **INT-04** | AES-256-GCM & ChaCha20-Poly1305 chéo giữa Browser và Python | Khóa 32B, IV 12B, Tag 16B, AAD giống nhau | Giải mã chéo khôi phục chính xác 100% plaintext. |

---

## 3. Phòng Lab Toán Học Minh Họa (Pure-Python Math Demo)

Theo gợi ý Phụ lục Báo cáo & Notebook, `crypto-lab/ecc_fp_demo.py` (~150 dòng Python thuần, không phụ thuộc thư viện mật mã ngoài) để trình diễn trực tiếp trước hội đồng chấm đồ án:
- Thực hiện phép cộng điểm $P + Q$, nhân đôi điểm $2P$, nghịch đảo modulo bằng Euclid mở rộng, và thuật toán **Double-and-Add** tính $Q = d \cdot G$ trên đường cong nhỏ $E(\mathbb{F}_{17}): y^2 \equiv x^3 + 2x + 2 \pmod{17}$ ($G = (5, 1), n = 19$) và $E(\mathbb{F}_{97}): y^2 \equiv x^3 + 2x + 3 \pmod{97}$.
- Khẳng định chính xác các mốc tính tay trong Báo cáo Chương 2: $2G = (6, 3)$, $3G = (10, 6)$, $19G = \mathcal{O}$, $d_A = 5 \Rightarrow Q_A = (9, 16)$, $d_B = 7 \Rightarrow Q_B = (0, 6)$, và bí mật chung $S = 5 Q_B = 7 Q_A = (10, 11)$.

---

## 4. Kết Quả Micro-Benchmark Thực Nghiệm (`docs/benchmark-results.json`)

> **Môi trường đo:** Windows 11 (`AMD Ryzen 5 5500`, `15.8 GB RAM`), Python `3.13.15` + `cryptography`, 1.000 vòng lặp cho mỗi phép đo ECC/AEAD (RSA-3072 KeyGen 30 vòng, Sign 200 vòng). Dữ liệu trình duyệt (`Web Crypto API` vs `@noble/curves`) được xuất trực tiếp thành **CSV/JSON** từ Menu `☰` trên web demo `https://ecc-rose.vercel.app`.

### 4.1. Đối sánh Thuật toán Bất đối xứng (cùng tầng Native — mức an toàn ~128-bit)

| Thuật toán | KeyGen TB | ECDH TB | Sign TB | Verify TB | Kích thước Khóa công khai | Kích thước Chữ ký |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Curve25519 / Ed25519** | `0.0338 ms` | `0.0329 ms` | `0.0334 ms` | `0.0943 ms` | `32 bytes` | `64 bytes` |
| **NIST P-256 (`secp256r1`)** | `0.0158 ms` | `0.0440 ms` | `0.0241 ms` | `0.0632 ms` | `65 B` raw / `91 B` SPKI (`33 B` nén) | `71 B` DER (`64 B` P1363) |
| **RSA-3072** | `161.1246 ms` | — | `1.5787 ms` | `0.0411 ms` | `422 bytes` SPKI | `384 bytes` |

*Nhận xét khoa học:* RSA-3072 tạo khóa chậm hơn ECC hơn **4.700–10.000 lần** và ký chậm hơn **47–65 lần** (chỉ xác minh nhanh nhờ $e = 65537$). Giữa hai đường cong ECC trên cùng tầng native có tối ưu phần cứng `ecp_nistz256`, **Curve25519** vẫn nhanh hơn ở phép thỏa thuận khóa `ECDH` (`0.0329 ms` vs `0.0440 ms`), khóa nhỏ nhất (`32 B`), và hằng thời gian tự nhiên.

### 4.2. Đối sánh Mã hóa Xác thực AEAD (1.000 vòng mỗi mức tải)

| Kích thước tin | AES-256-GCM (`mean_ms` / Băng thông) | ChaCha20-Poly1305 (`mean_ms` / Băng thông) |
| :--- | :---: | :---: |
| **64 B** | `0.0012 ms` (`50.86 MB/s`) | `0.0012 ms` (`50.86 MB/s`) |
| **1 KB** | `0.0015 ms` (`651.04 MB/s`) | `0.0017 ms` (`574.45 MB/s`) |
| **16 KB** | `0.0047 ms` (`3.324,47 MB/s`) | `0.0073 ms` (`2.140,41 MB/s`) |

---

## 5. Kết Quả Kiểm Thử Chịu Tải Bằng Grafana k6 (`docs/k6-results.json`)

Toàn bộ kịch bản đã được chạy thực tế bằng **Grafana k6 `v2.4.0`** trên cùng cấu hình máy (`AMD Ryzen 5 5500`, `15.8 GB RAM`, `Node v24.15.0`):

### 5.1. Hai kịch bản đã thực thi thực tế
1. **Profile A — WebSocket Relay 5.000 VUs Local (`loadtest/profile-a-local-5k.js` → `src/bench/ws-relay-server.ts`):**
   - Dùng `SharedArray` nạp sẵn 200 khung E2EE Envelope 15 trường hợp lệ (chỉ đo tải định tuyến + validate Zod phía Server, tránh nghẽn Goja VM), step-ramp `0 → 1.000 → 2.500 → 5.000 VUs` và giữ kết nối bền với nhịp gửi `400 ms/tin` (`~12.500 msg/s` ở pha đỉnh).
2. **Profile Smoke Online — Vercel Production (`loadtest/smoke-vercel.js` → `https://ecc-rose.vercel.app/api/v1/health`):**
   - Ramp `15 → 30 VUs` trong 40s kiểm tra HTTP `GET /api/v1/health` (Vercel Fluid Compute `iad1` + Neon Postgres `SELECT 1`): **424/424 request thành công (`0.00%` lỗi, `socket_errors = 0`)**, `med = 498.13 ms`, `avg = 626.65 ms`, `p(90) = 543.73 ms`, `p(95) = 1.731,22 ms` (đuôi p95 vọt qua mốc `1500 ms` do độ trễ cold-start TLS/Neon xuyên lục địa Việt Nam → Washington D.C.).

### 5.2. Ba điểm quan sát kết nối & Ngưỡng đạt thực đo (Profile A — 5.000 VUs)

| Chỉ số / Điểm quan sát | Giá trị thực đo | Ngưỡng mục tiêu | Trạng thái |
| :--- | :---: | :---: | :---: |
| **1. Attempted Connections (`k6 ws_sessions`)** | **`6.734`** | Step-ramp sạch | Đạt |
| **2. Accepted Upgrades (`Server HTTP 101`)** | **`6.734` (`100%`)** | Không rớt handshake | Đạt |
| **3. Peak Active Open Sockets (`Server`)** | **`5.002`** (sau test về **`0`**) | Đạt đỉnh 5.000 & đóng sạch | Đạt |
| **`relayedCount` (`ws_msgs_sent`)** | **`1.357.253` gói E2EE** (`8.482,55 msg/s` TB cả phiên) | Xác thực Zod 100% | Đạt |
| **`ws_connecting`** | `avg = 4.90 ms`, **`p(95) = 31.98 ms`** | `p(95) < 1000 ms` | **PASS** |
| **`message_round_trip_time`** | **`avg = 4.76 ms`**, `med = 1.00 ms`, **`p(95) = 31 ms`**, **`p(99) = 62 ms`** | `avg < 18 ms`, `p95 < 250 ms`, `p99 < 500 ms` | **PASS** |
| **`socket_errors` (Custom Counter)** | **`0`** | `count == 0` | **PASS** |
| **`malformed_messages` (Custom Counter)** | **`0`** | `count == 0` | **PASS** |
| **Bộ nhớ Server (`ws-relay-server`)** | `heapUsed = 42.20 MB`, `rss = 248.95 MB` | Ổn định, không rò rỉ | Đạt |
