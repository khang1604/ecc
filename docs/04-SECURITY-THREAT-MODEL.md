# 04 — Mô Hình Mối Đe Dọa & Kiểm Soát Bảo Mật (Security Threat Model)

Tài liệu này phân tích hệ thống theo mô hình **STRIDE**, tổng hợp các lỗ hổng mật mã đặc thù của ECC (từ Báo cáo Chương 3 & 112 nguồn nghiên cứu trong Notebook), và ràng buộc các biện pháp phòng thủ **Fail-Closed / Defense-in-Depth**.

---

## 1. Giả Định Tin Cậy & Ranh Giới Tấn Công (Trust Boundaries)

- **Trusted Zone (Vùng tin cậy):** Thiết bị đầu cuối của người dùng (Client Alice, Client Bob) trong quá trình vận hành bình thường.
- **Untrusted Zone (Vùng không tin cậy):**
  - Mạng Internet công cộng (kẻ tấn công chủ động Dolev-Yao: có thể nghe lén, chặn, sửa, phát lại, chèn gói tin).
  - **Zero-Knowledge Server** (mô hình *Honest-but-Curious* cho tính sẵn sàng, và *Malicious* đối với tính bí mật & toàn vẹn nội dung: ngay cả khi Server bị chiếm quyền kiểm soát, kẻ tấn công không thể giải mã tin nhắn hay giả mạo chữ ký của Alice).

---

## 2. Phân Tích Lỗ Hổng Mật Mã ECC & Biện Pháp Phòng Thủ Bắt Buộc

| # | Mối đe dọa / Lỗ hổng | Cơ chế khai thác & Dẫn chứng thực tế | Biện pháp phòng thủ bắt buộc trong hệ thống |
| :--- | :--- | :--- | :--- |
| **T-01** | **Man-in-the-Middle (MITM) trên ECDH** | ECDH thuần túy không xác thực chủ thể. Kẻ tấn công (hoặc Server độc hại) tráo `Q_A, Q_B` bằng khóa của hắn để giải mã toàn bộ lưu lượng. | 1. Ký `Signed Prekey (SPK)` bằng `Identity Key (IK)` dài hạn.<br>2. Ký mọi gói tin E2EE bằng `IK` (Encrypt-then-Sign).<br>3. Cung cấp **Safety Number** (SHA-256 fingerprint của `IK`) để người dùng đối chiếu ngoài băng. |
| **T-02** | **Invalid Curve Attack (NIST P-256)** | Phép nhân vô hướng trên Weierstrass không dùng tham số $b$. Kẻ tấn công gửi điểm $P'$ nằm trên đường cong yếu $E_{invalid}$ có các cấp nguyên tố nhỏ $l_i$, rồi khôi phục khóa bí mật qua **Định lý Số dư Trung Hoa (CRT)**. | Thực hiện nghiêm ngặt **Public Key Validation (PKV — NIST SP 800-56A)** trước khi nhân điểm: $Q \neq \mathcal{O}$, $x, y \in [0, p-1]$, và $y^2 \equiv x^3 - 3x + b \pmod p$. |
| **T-03** | **Small-Subgroup Confinement Attack (Curve25519)** | Curve25519 có cofactor $h = 8$. Điểm thuộc nhóm con bậc 2, 4, 8 có thể làm lộ 3 bit thấp nhất của khóa riêng nếu không xử lý. | Bắt buộc áp dụng **Scalar Clamping** theo RFC 7748 (`d` chia hết cho 8) + kiểm tra hằng thời gian từ chối Shared Secret toàn `0x00...00`. |
| **T-04** | **Tái sử dụng Nonce $k$ trong ECDSA (Nonce Reuse)** | Ký 2 thông điệp $m_1, m_2$ bằng cùng $k$ cho ra cùng $r$, kẻ tấn công tính trực tiếp $k = (z_1-z_2)(s_1-s_2)^{-1} \bmod n$ và $d_A = r^{-1}(s_1 k - z_1) \bmod n$ (sự cố PlayStation 3, ví Bitcoin). | **Cấm** tự sinh $k$ bằng PRNG yếu. Dùng **RFC 6979** (HMAC-DRBG tất định) hoặc chuyển sang **Ed25519 (RFC 8032)**. |
| **T-05** | **Lệch bit Nonce & Tấn công lưới HNP (CVE-2024-31497)** | Nếu vài bit MSB của nonce bị cố định/lệch (điển hình PuTTY dùng SHA-512 cho NIST P-521 làm 9 bit MSB luôn bằng 0), chỉ cần **58–60 chữ ký** là đủ dựng ma trận lưới (LLL/BKZ) giải bài toán Hidden Number Problem (HNP) khôi phục $d_A$. | Luôn ghép hàm băm đúng độ dài bậc đường cong (SHA-256 cho P-256), tuân thủ đầy đủ `bits2octets` trong RFC 6979, và dùng thư viện chuẩn đã được kiểm toán; hỗ trợ **Hedged Signatures** (trộn thêm entropy tươi) chống Fault Injection khi triển khai phần cứng. |
| **T-06** | **Double Public Key Signing Function Oracle (EdDSA)** | Nghiên cứu `arXiv:2308.15009`: API ký Ed25519 nhận `pub_key` và `priv_key` làm 2 tham số rời; nếu kẻ tấn công bơm `pub_key` giả khi gọi ký, chúng biến hàm ký thành Oracle khôi phục khóa riêng. | Hàm `signWithEd25519KeyPair()` **chỉ nhận đối tượng `Ed25519KeyPair` khép kín** và tự tái dẫn xuất `ed25519.getPublicKey(privateKey)` đối chiếu hằng thời gian với `keyPair.publicKey` trước khi ký. |
| **T-07** | **Tấn công kênh bên (Timing & Cache-Timing)** | Rẽ nhánh phụ thuộc bit bí mật trong Double-and-Add hoặc tra bảng S-box AES bằng phần mềm trên CPU không có AES-NI làm rò rỉ khóa qua độ trễ. | Chỉ dùng thư viện constant-time (Montgomery Ladder cho X25519, Complete Addition Law cho Ed25519). Hỗ trợ **ChaCha20-Poly1305** (kiến trúc ARX constant-time) mặc định bên cạnh AES-256-GCM. |
| **T-08** | **Trùng lặp IV/Nonce trong AES-256-GCM** | Lặp lại `(K_enc, iv)` làm lộ khóa xác thực GHASH và cho phép XOR hai bản mã khôi phục plaintext. | Mỗi tin nhắn sinh Ephemeral Key mới → HKDF ra `K_enc` duy nhất cho từng gói tin kèm IV 96-bit CSPRNG, tránh hoàn toàn rủi ro vượt ngưỡng $2^{32}$ của NIST SP 800-38D. *(XChaCha20 192-bit dành cho Phase 2).* |
| **T-09** | **Chỉnh sửa, Tráo người gửi & Phát lại (Tampering / Replay)** | Kẻ tấn công lật 1 bit bản mã, đổi trường `senderId`/`recipientId`, hoặc gửi lại gói tin hợp lệ cũ. | 1. Ràng buộc toàn bộ metadata vào **AAD** mã hóa tiền tố độ dài (`ECC-CHAT-AAD-v1`).<br>2. **Verify-before-Decrypt** bằng chữ ký số `senderIkSignPub`.<br>3. Kiểm tra `msgId` (UUIDv4) qua `ReplayGuard` (5.000 mục gần nhất). |
| **T-10** | **Thu thập ngay, giải mã sau (HNDL — Máy tính lượng tử)** | Thuật toán Shor trên máy tính lượng tử quy mô lớn (CRQC) có thể giải ECDLP trong thời gian đa thức, đe dọa dữ liệu đã thu thập từ hiện tại. | Giải quyết theo lộ trình Phase 2 bằng kiến trúc lai **Hybrid PQC (`X25519 + ML-KEM-768/1024`, FIPS 203)** (chi tiết tại `06-ROADMAP-AND-PQC.md`). |

---

## 3. Ma Trận Mối Đe Dọa Tầng Ứng Dụng & Hạ Tầng (STRIDE + AppSec Controls)

| Nhóm STRIDE | Kịch bản tấn công ứng dụng | Kiểm soát bảo mật bắt buộc (Hard Invariants) |
| :--- | :--- | :--- |
| **Spoofing (Giả mạo)** | Gửi gói tin giả mạo `senderId` của user khác; đánh cắp JWT qua XSS. | Server luôn xác thực `senderId === jwt.sub`; lưu JWT trong cookie `HttpOnly; Secure; SameSite=Strict`; đặt các security headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`). *(CSP nonce chặt chẽ thuộc hardening Phase 2).* |
| **Tampering (Can thiệp)** | SQL Injection vào truy vấn tìm user/prekey; chỉnh sửa gói tin lưu trong bảng `messages`. | 100% truy vấn dùng **Parameterized Queries** (`@neondatabase/serverless`); kiểm tra schema đầu vào nghiêm ngặt (Zod); mọi sửa đổi trên `messages` bị Client phát hiện ngay qua chữ ký số & AEAD Auth Tag. |
| **Repudiation (Chối bỏ)** | Người gửi phủ nhận đã phát đi thông điệp hoặc Server phủ nhận sự cố truy cập trái phép. | Gói tin được ký bằng `IK_sign` (chống chối bỏ); Server ghi log kiểm toán cấu trúc UTC ISO-8601 JSON (`timestamp`, `event_type`, `user_id`, `client_ip`, `status`) cho đăng nhập thất bại, khóa tài khoản, reset khóa và chặn rate-limit. |
| **Information Disclosure (Lộ thông tin)** | Lộ stack trace, rò rỉ khóa bí mật trong `localStorage` hoặc log; lộ JWT trên URL. | Tắt stack trace ở production; `poweredByHeader: false`; cấm lưu Private Key ở `localStorage` (`IndexedDB v2`: P-256 `extractable: false`, Curve25519 bọc bởi **Master Wrapping Key `AES-256-GCM extractable: false`**); dùng JWT cookie `HttpOnly` cho cả REST và SSE; tuyệt đối không ghi secret/plaintext/token vào log. |
| **Denial of Service (DoS)** | Tấn công rút cạn kho `One-Time Prekeys` của nạn nhân; bơm payload JSON khổng lồ hoặc brute-force đăng nhập. | Rate limit nguyên tử trên bảng SQL `rate_limits` cho `login` (5 fails/15 phút), `register` (5 req/15 phút), `prekey-bundle` (30 req/phút), `keys/*` (10 req/phút), và `messages` (120 req/phút); giới hạn HTTP body `<= 1 MB`, E2EE envelope `<= 64 KB`, `max_limit <= 100`; đặt timeout `8000 ms` cho DB query. |
| **Elevation of Privilege (Leo thang quyền)** | BOLA/IDOR: User A nạp/reset Prekey của User B hoặc đọc bản ghi DB của User B qua `/api/v1/messages/audit`. | Mọi endpoint đọc/ghi tài nguyên cá nhân đều lấy `user_id` từ phiên JWT đã xác thực trên Server; `GET /api/v1/messages/audit` bắt buộc lọc `sender_id = jwt.sub OR recipient_id = jwt.sub` (không bao giờ tin `userId` từ body/params). |

---

## 4. Quy Tắc An Toàn Riêng Cho Chế Độ Demo Trên Vercel
- Hai nút kiểm tra phòng thủ trong Ngăn ổ khóa ẩn (**Thử sửa bản mã** & **Thử giả mạo khóa**) thực thi **hoàn toàn cục bộ trong bộ nhớ phiên trình duyệt (Client-side Sandbox)**: lật 1 bit bản mã hoặc tráo khóa tạm thời giả rồi đưa qua bộ `Verify-before-Decrypt` thật. **Tuyệt đối không mở bất kỳ cờ `DEMO_TAMPER_MODE` hay cửa hậu sửa dữ liệu nào trên Zero-Knowledge Server deploy online.**
- Toàn bộ thuật toán toán học tự viết bằng Python thuần và script khai thác **Nonce Reuse** được cô lập trong thư mục `crypto-lab/`, kèm cảnh báo rõ ràng không dùng cho môi trường thật.
