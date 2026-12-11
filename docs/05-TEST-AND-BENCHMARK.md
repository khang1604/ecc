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
| **SEC-06** | **Thực nghiệm khai thác ECDSA Nonce Reuse (Báo cáo §4.2 KB2)** | Trong `crypto-lab/`: ký 2 thông điệp khác nhau $m_1, m_2$ bằng cùng một nonce $k$ trên NIST P-256; chạy thuật toán khôi phục $k = (z_1-z_2)(s_1-s_2)^{-1} \bmod n$ và $d_A = r^{-1}(s_1 k - z_1) \bmod n$. | Khôi phục chính xác **100%** giá trị $k$ và khóa bí mật $d_A$ trong **< 10 ms**. Sau đó chạy đối chứng với **RFC 6979** và **Ed25519**: chứng minh hai thông điệp khác nhau luôn sinh $r_1 \neq r_2$, triệt tiêu lỗ hổng. |
| **SEC-07** | **Phòng thủ Double Public Key Oracle (Ed25519)** | Kiểm tra đơn vị trên `Curve25519SuiteAdapter`: xác minh hàm ký không chấp nhận khóa công khai rời bên ngoài và luôn tạo chữ ký nhất quán khớp với `KeyPair` nội bộ. | 100% pass; không tồn tại đường truyền `pub_key` giả mạo vào tiến trình ký. |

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

Theo gợi ý Phụ lục Báo cáo & Notebook, `crypto-lab/` chứa 1 module Python thuần (~80–120 dòng, không phụ thuộc thư viện mật mã ngoài) để trình diễn trực tiếp trước hội đồng chấm đồ án:
- Thực hiện phép cộng điểm $P + Q$, nhân đôi điểm $2P$, nghịch đảo modulo bằng Euclid mở rộng, và thuật toán **Double-and-Add** tính $Q = d \cdot G$ trên đường cong nhỏ trên trường hữu hạn $\mathbb{F}_p$ (ví dụ $E: y^2 \equiv x^3 + 2x + 2 \pmod{17}$ hoặc $p = 97$).
- In bảng từng bước bit nhị phân của Double-and-Add, chứng minh $d_A \cdot (d_B \cdot G) = d_B \cdot (d_A \cdot G)$ và minh họa ký/xác minh ECDSA bằng tay với số nhỏ.

---

## 4. Kế Hoạch Benchmark Vi Mô (Cryptographic Micro-Benchmarks)

Đo lường trên 2 kênh bổ trợ cho nhau để lấy bảng số liệu chính xác đưa vào **Báo cáo Chương 4**:
1. **Đo thực tế trên Web Demo (Browser Telemetry):** Mỗi tin nhắn gửi/nhận bằng **Curve25519** hoặc **NIST P-256** đều đo thời gian thật (`performance.now()`) của từng pha `ECDH`, `AES-256`/`AEAD`, `Chữ ký số` và cho phép tải xuống trực tiếp bằng nút **Tải file CSV / JSON** trong Menu `☰`.
2. **Micro-benchmark tự động (`crypto-lab/`):** Đo lường lặp tối thiểu **1.000 – 10.000 vòng** (có bước warm-up, ghi nhận `mean`, `median`, `p95`, `p99`, và thông số CPU/OS) cho cả 2 bộ chuẩn:

| Phép toán đo đạc | Mốc tham chiếu NIST P-256 (Báo cáo) | Mốc tham chiếu Curve25519 / Ed25519 (Báo cáo) | Mở rộng so sánh bổ sung |
| :--- | :--- | :--- | :--- |
| Tạo cặp khóa (KeyGen) | ~0.15 ms | ~0.04 ms | Đối chiếu thêm RSA-3072 (~180 ops/s) để minh họa tỷ lệ vượt trội của ECC. |
| Tính Shared Secret (ECDH/X25519) | ~0.42 ms | ~0.11 ms | Đo kèm chi phí PKV (P-256) vs Clamping (X25519). |
| Ký số (Signing) | ~0.38 ms | ~0.08 ms | So sánh ECDSA P-256 (RFC 6979) vs Ed25519. |
| Xác minh chữ ký (Verification) | ~0.85 ms | ~0.22 ms | So sánh ECDSA P-256 vs Ed25519. |
| Mã hóa/Giải mã AEAD (1 KB & 64 KB) | AES-256-GCM | ChaCha20-Poly1305 / XChaCha20-Poly1305 | Ghi nhận băng thông (MB/s) và cờ hỗ trợ AES-NI / ARMv8. |

---

## 5. Kịch Bản Kiểm Thử Chịu Tải WebSocket Bằng Grafana k6

Bám sát **Báo cáo §4.3** và hướng dẫn chuẩn từ tài liệu Notebook (module `k6/websockets`):

### 5.1. Hai kịch bản tải chuẩn hóa cho Vercel + Báo cáo
1. **Profile Smoke (Vercel Online — `loadtest/smoke-vercel.js`):**
   - Kiểm thử trực tiếp lên URL Vercel Hobby (20–50 VUs gửi/nhận tin bản mã qua REST/SSE) để xác nhận hệ thống online ổn định không nghẽn cổ chai mà không vượt quota free tier.
2. **Profile A — Kịch bản Chuẩn theo Báo cáo §4.3 (`loadtest/profile-a-local-5k.js` → `src/bench/ws-relay-server.ts`):**
   - Tái dùng chung Zod schema E2EE Envelope với ứng dụng chính trên 1 local WebSocket relay node gọn để đo chính xác `% CPU/RAM` và `5.000 VUs` cho Chương 4:
   - **Ramp-up (Step-ramp):** 0 → 1.000 → 2.500 → 5.000 VUs trong 3 phút (tránh hiện tượng *connection stampede* / *thundering herd*).
   - **Steady State:** Duy trì 5.000 kết nối WebSocket mở đồng thời trong 5 phút, gửi gói tin E2EE liên tục đạt mục tiêu thông lượng **> 12.000 msg/s**.
   - **Ramp-down:** Đóng kết nối chủ động qua `webSocket.close()` trong 1 phút (tránh k6 bị treo chờ `gracefulStop`).
3. **Profile B — Kịch bản Mở rộng Soak & Spike (Tham khảo Notebook §2.1):**
   - Ramp-up 0 → 10.000 VUs (5 phút) → Soak 15 phút (phát hiện memory leak socket buffer) → Spike 50.000 VUs (2 phút, trên hạ tầng multi-node/tuned OS `ulimit -n`).

### 5.2. Ba điểm quan sát kết nối bắt buộc
1. **Attempted Connections:** Bộ đếm tại k6 Load Generator.
2. **Accepted Upgrades (HTTP 101):** Số liệu tại Reverse Proxy / Server HTTP upgrade hook.
3. **Active Open Sockets:** Bảng socket mở thực tế trong bộ nhớ của Zero-Knowledge Server.

### 5.3. Ngưỡng đạt (k6 Thresholds — Bắt buộc trong CI/CD)

| Metric | Loại | Ngưỡng đạt (Profile A — 5.000 VUs) | Ghi chú kỹ thuật |
| :--- | :--- | :--- | :--- |
| `ws_connecting` | Trend | `p(95) < 1000ms` | Thời gian hoàn tất bắt tay WebSocket. |
| `message_round_trip_time` | Custom Trend | `avg < 18ms`, `p(95) < 250ms`, `p(99) < 500ms` | Độ trễ ứng dụng từ lúc gửi đến lúc nhận `msg.deliver`/`msg.ack`. |
| `socket_errors` | **Custom Counter** | **`count == 0`** | **Bắt buộc:** k6 mặc định thoát exit code 0 kể cả khi WS handshake lỗi hàng loạt; Counter này ép fail bài test nếu có lỗi. |
| `malformed_messages` | **Custom Counter** | **`count == 0`** | Đảm bảo 100% khung tin định tuyến không bị hỏng cấu trúc. |
| `server_cpu_usage` | System Metric | `< 15%` (ở mức tải thực nghiệm chuẩn) | Xác minh lợi thế đẩy toàn bộ gánh nặng mật mã về Client. |
| `server_memory_delta` | System Metric | Ổn định sau ramp-down (chênh lệch `< 5%`) | Chứng minh không có rò rỉ bộ nhớ socket sau khi đóng kết nối. |
