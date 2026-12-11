# 02 — Đặc Tả Giao Thức Mật Mã ECC (Cryptographic Protocol Specification)

Tài liệu này định nghĩa chi tiết các bộ tham số toán học, thuật toán thỏa thuận khóa, dẫn xuất khóa, mã hóa xác thực (AEAD), chữ ký số, cấu trúc gói tin và các ràng buộc bảo mật bắt buộc khi triển khai.

---

## 1. Bộ Thuật Toán Hỗ Trợ (Cipher Suites)

Hệ thống hỗ trợ 2 bộ chuẩn 256-bit (tương đương mức an toàn **128-bit security strength** theo **NIST SP 800-57 Part 1 Rev. 5**) để phục vụ vận hành thực tế và đo lường đối sánh:

| Mã Suite (`cipher_suite`) | Trao đổi khóa (Key Agreement) | Chữ ký số (Signature) | Dẫn xuất khóa (KDF) | Mã hóa xác thực (AEAD) | Mục đích sử dụng |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`ECC-25519-CHACHA-v1`** *(Mặc định)* | **X25519** (Curve25519, RFC 7748) | **Ed25519** (EdDSA, RFC 8032) | HKDF-SHA256 (RFC 5869) | **ChaCha20-Poly1305** (RFC 8439) hoặc **XChaCha20-Poly1305** (192-bit Nonce) | Hiệu năng cao hơn 3x–4x, constant-time tự nhiên, kháng Timing Attack & Invalid Curve Attack. |
| **`ECC-P256-AESGCM-v1`** *(Đối chiếu FIPS/NIST)* | ECDH trên **NIST P-256** (`secp256r1`) | **ECDSA P-256** + SHA-256 + **RFC 6979** (Deterministic Nonce) | HKDF-SHA256 (RFC 5869) | **AES-256-GCM** (96-bit IV, 128-bit Tag) | Tương thích chuẩn TLS/X.509/Web Crypto API gốc, đối chiếu chuẩn FIPS/NIST. |

---

## 2. Tham Số Đường Cong & Quy Tắc Xác Thực Khóa Công Khai

### 2.1. NIST P-256 (`secp256r1`)
- **Phương trình Weierstrass rút gọn:** $y^2 \equiv x^3 + ax + b \pmod p$ với $a = -3 \pmod p$.
- **Số nguyên tố Solinas:** $p = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1$.
- **Cofactor:** $h = 1$ (mọi điểm hợp lệ trên đường cong đều thuộc nhóm nguyên tố cấp $n$).
- **Tối ưu cài đặt:** Thư viện chuẩn dùng hệ tọa độ **Jacobian** $(X:Y:Z)$ với $x = X/Z^2, y = Y/Z^3$ để triệt tiêu phép chia nghịch đảo modulo trong vòng lặp nhân vô hướng.

#### Bắt buộc: Public Key Validation (PKV — NIST SP 800-56A)
Trước mọi phép toán ECDH hoặc xác minh ECDSA trên NIST P-256, Client **phải** xác thực khóa công khai $Q = (x_Q, y_Q)$ nhận từ bên ngoài nhằm chặn triệt để **Invalid Curve Attack** (khai thác qua Định lý Số dư Trung Hoa — CRT):
1. Kiểm tra $Q \neq \mathcal{O}$ (không phải điểm ở vô cực).
2. Kiểm tra tọa độ thuộc trường hữu hạn: $x_Q, y_Q \in [0, p - 1]$.
3. Kiểm tra điểm nằm trên đường cong: $y_Q^2 \equiv x_Q^3 - 3x_Q + b \pmod p$.
4. *(Ghi chú toán học: Vì $h = 1$, khi 3 điều kiện trên thỏa mãn thì tự động suy ra $n \cdot Q = \mathcal{O}$).*

### 2.2. Curve25519 (`X25519` / `Ed25519`)
- **Phương trình Montgomery (X25519):** $y^2 \equiv x^3 + 486662x^2 + x \pmod p$ với $p = 2^{255} - 19$, điểm cơ sở $u = 9$, cofactor $h = 8$ (bậc nhóm $8q$).
- **Phương trình Twisted Edwards (Ed25519 — song ánh với Curve25519):** $-x^2 + y^2 \equiv 1 - \frac{121665}{121666} x^2 y^2 \pmod p$.
- **Thuật toán nhân vô hướng:** **Montgomery Ladder** chỉ tính trên tọa độ $X$, thực thi thời gian hằng định (**constant-time**), tự động kháng Timing Attack và có tính **Twist Security**.

#### Bắt buộc: Phòng thủ Cofactor & Small-Subgroup Attack (RFC 7748)
1. **Scalar Clamping (Kẹp khóa riêng 32 bytes):**
   - `d[0] &= 248` (xóa 3 bit thấp nhất → $d$ là bội của 8, triệt tiêu ảnh hưởng nhóm con bậc 2, 4, 8).
   - `d[31] &= 127` và `d[31] |= 64` (xóa bit 255, đặt bit 254 = 1).
2. **Giá trị phi chuẩn tắc (Non-canonical inputs):** Theo RFC 7748 §5, chấp nhận tọa độ $u \in [2^{255}-19, 2^{255}-1]$ và rút gọn modulo $p$.
3. **Từ chối Shared Secret toàn 0 (All-zero check):** Sau phép nhân X25519, **bắt buộc kiểm tra hằng thời gian** xem kết quả 32 bytes có bằng `0x00...00` không (dấu hiệu kẻ tấn công gửi điểm bậc nhỏ — low-order point). Nếu toàn 0 → hủy phiên ngay lập tức.

---

## 3. Phân Tách Khóa & Luồng Thỏa Thuận Khóa (Key Hierarchy & Prekey Flow)

Mỗi người dùng sở hữu hệ thống khóa phân tách rõ vai trò (**tuyệt đối không dùng chung một cặp khóa cho cả ECDH và ký số**), và khi đăng ký tài khoản Client sinh đồng thời **2 bộ khóa độc lập cho cả `ECC-25519-CHACHA-v1` và `ECC-P256-AESGCM-v1`** (Dual-Suite Registration) để hỗ trợ chuyển đổi đường cong ngay trong cùng cuộc trò chuyện:

| Loại khóa | Thuật toán | Vòng đời | Nơi lưu Private Key | Công khai trên Server |
| :--- | :--- | :--- | :--- | :--- |
| **Identity Key (`IK`)** | Ed25519 & ECDSA P-256 | Dài hạn (theo thiết bị/tài khoản, tái tạo khi reset trên máy mới) | Client Keystore (`extractable: false` cho P-256) | Có (`ik_25519_pub`, `ik_p256_pub`) |
| **Signed Prekey (`SPK`)** | X25519 & ECDH P-256 | Trung hạn (xoay định kỳ 7–30 ngày, mỗi suite 1 khóa hoạt động) | Client Keystore | Có (`spk_pub` + `spk_sig` ký bởi `IK`) |
| **One-Time Prekeys (`OPK_i`)** | X25519 & ECDH P-256 | Dùng 1 lần duy nhất cho phiên khởi tạo offline | Client Keystore (xóa ngay sau khi giải mã tin đầu tiên) | Có (Server tiêu thụ nguyên tử khi cấp phát cho người gửi) |
| **Ephemeral Key (`EK`)** | X25519 hoặc ECDH P-256 | Tạm thời theo phiên / tin nhắn (đảm bảo Forward Secrecy) | RAM tại Client (hủy ngay sau dẫn xuất khóa) | Chỉ gửi phần public (`ephemeral_pubkey`) trong gói tin |

### Đo lường thời gian thực thi phía Client (Telemetry cho Báo cáo)
Mỗi lượt gửi/nhận tin nhắn trên trình duyệt ghi lại chính xác thời gian (`performance.now()`, đơn vị `ms`) của từng pha: `ecdhMs` (PKV/Clamping + nhân vô hướng + HKDF), `encryptMs`/`decryptMs` (AEAD + AAD), và `signMs`/`verifyMs` (ký/xác minh), chỉ lưu cục bộ ở Client để hiển thị trong Ngăn ổ khóa và xuất CSV/JSON báo cáo.

### 3.1. Xác thực Prekey Bundle & Tính Shared Secret (Chống MITM)
Khi **Alice** bắt đầu gửi tin cho **Bob** (dù Bob Online hay Offline):
1. Alice tải `PrekeyBundle(Bob) = { ik_pub_B, spk_id, spk_pub_B, spk_sig_B, opk_id?, opk_pub_B? }` từ Server.
2. **Bước xác thực chống MITM:** Alice xác minh chữ ký `spk_sig_B` trên dữ liệu chuẩn hóa `("ECC-CHAT-SPK-v1" || bob_id || spk_id || spk_pub_B)` bằng `ik_pub_B`. Nếu sai chữ ký → **từ chối và cảnh báo MITM**.
3. Alice kiểm tra PKV trên `spk_pub_B` (và `opk_pub_B` nếu có).
4. Alice sinh cặp khóa tạm thời `EK_A = (ek_priv_A, ek_pub_A)`.
5. Alice tính bí mật chung:
   - Nếu có `opk_pub_B` (chế độ tăng cường Forward Secrecy ngay gói đầu):
     $$DH_1 = \text{ECDH}(ek_{priv, A}, spk_{pub, B}), \quad DH_2 = \text{ECDH}(ek_{priv, A}, opk_{pub, B})$$
     $$\text{IKM} = DH_1 \parallel DH_2$$
   - Nếu hết `OPK` (fallback an toàn):
     $$\text{IKM} = \text{ECDH}(ek_{priv, A}, spk_{pub, B})$$
   *(Mọi tọa độ $x_S$ được chuẩn hóa độ dài cố định 32 bytes big-endian cho P-256 hoặc little-endian 32 bytes cho X25519).*

### 3.2. Dẫn Xuất Khóa Phiên Bằng HKDF-SHA256 (RFC 5869)
Tuyệt đối không dùng trực tiếp tọa độ $x_S$ làm khóa AES/ChaCha20. Phải đưa qua **HKDF-SHA256**:

- **Extract:**
  $$\text{PRK} = \text{HMAC-SHA256}(\text{salt}, \text{IKM})$$
  Trong đó `salt` = 32 bytes ngẫu nhiên gửi kèm (`kdf_salt`) hoặc `SHA-256("ECC-E2EE-CHAT-SALT-v1" || sorted(sender_id, recipient_id))`.
- **Expand:**
  $$\text{OKM} = \text{HKDF-Expand}(\text{PRK}, \text{info}, L = 64\text{ bytes})$$
  - `info` (Domain Separation Context):
    `"ECC-E2EE-CHAT-v1|" || cipher_suite || "|" || sender_id || "|" || recipient_id || "|" || session_id`
  - Chia `OKM` thành:
    - `K_enc` (bytes `0..31`, 256-bit): Khóa mã hóa AEAD cho tin nhắn.
    - `K_chain` (bytes `32..63`, 256-bit): Khóa chuỗi để xoay vòng (Symmetric Ratchet / Key Rotation) cho các tin nhắn tiếp theo trong phiên, bảo vệ trước giới hạn $2^{32}$ nonce của AES-GCM.

---

## 4. Mã Hóa Xác Thực (AEAD) & Ký Số Gói Tin

### 4.1. Quy tắc AEAD (Encrypt-with-AAD)
- **AES-256-GCM (NIST SP 800-38D):**
  - Khóa: 256-bit (`K_enc`).
  - IV / Nonce: **96-bit (12 bytes)** duy nhất tuyệt đối cho mỗi tin nhắn dưới cùng một `K_enc`.
  - Auth Tag: **128-bit (16 bytes)**.
  - Giới hạn an toàn: Bắt buộc xoay khóa phiên (re-key) sau tối đa **10.000 tin nhắn** hoặc **24 giờ** (thấp hơn rất nhiều so với ngưỡng nghịch lý ngày sinh $2^{32}$).
- **ChaCha20-Poly1305 (RFC 8439) / XChaCha20-Poly1305:**
  - Khóa: 256-bit; Auth Tag: 128-bit; Nonce: 96-bit (ChaCha20) hoặc **192-bit / 24 bytes** (XChaCha20 — sinh ngẫu nhiên an toàn không lo đụng độ).
  - Bắt buộc ưu tiên trên thiết bị thiếu tăng tốc phần cứng AES-NI / ARMv8 Crypto Extensions để tránh **Cache-Timing Attack**.
- **Ràng buộc dữ liệu liên kết (AAD — Associated Authenticated Data):**
  Mọi phép mã hóa AEAD **bắt buộc** truyền chuỗi `AAD` chuẩn hóa:
  $$\text{AAD} = \text{CanonicalBytes}(\text{version}, \text{cipher\_suite}, \text{message\_id}, \text{sender\_id}, \text{recipient\_id}, \text{timestamp}, \text{ephemeral\_pubkey}, \text{prekey\_id})$$
  *Ý nghĩa:* Nếu kẻ tấn công hoặc Server cố sửa `sender_id`, `recipient_id` hoặc tráo đổi `ephemeral_pubkey` trên gói tin hợp lệ của người khác, kiểm tra `auth_tag` sẽ lập tức thất bại.

### 4.2. Quy tắc Ký Số (Encrypt-then-Sign)
Sau khi có `(ciphertext, auth_tag)`, Client gửi sử dụng **Identity Private Key (`IK_A`)** để ký lên bản băm của toàn bộ bao gói chuẩn hóa:
$$\text{SigningInput} = \text{"ECC-E2EE-MSG-SIG-v1"} \parallel \text{SHA-256}(\text{AAD} \parallel \text{iv} \parallel \text{ciphertext} \parallel \text{auth\_tag})$$

- **Với ECDSA P-256:**
  - **Bắt buộc sử dụng RFC 6979** (HMAC-DRBG với SHA-256) khi triển khai trên backend/Python/native; trên trình duyệt Web Crypto API sử dụng CSPRNG của OS (`crypto.subtle.sign`) kết hợp kiểm thử đối chứng RFC 6979 trong `crypto-lab/`.
  - Chuẩn hóa **Low-S** ($s \le n/2$) để tránh tính dễ uốn chữ ký (Signature Malleability).
  - Không bao giờ dùng hàm băm có độ dài bit nhỏ hơn bậc đường cong $n$ (bài học từ lỗ hổng **PuTTY CVE-2024-31497** trên P-521 dùng SHA-512 gây lệch 9 bit MSB và bị bẻ khóa qua HNP chỉ với 58–60 chữ ký).
- **Với Ed25519 (RFC 8032):**
  - Tự động sinh nonce tất định $r = \text{SHA-512}(h_{32..63} \parallel m)$ và áp dụng quy luật cộng điểm hoàn chỉnh.
  - **Phòng thủ Double Public Key Oracle (`arXiv:2308.15009`):** API ký chỉ nhận đối tượng `KeyPair` khép kín (hoặc tự tái dẫn xuất `pub_key` từ `priv_key`); **cấm** nhận tham số `pub_key` rời từ bên ngoài trong hàm ký.

---

## 5. Đặc Tả Cấu Trúc Gói Tin E2EE (Wire Format)

Cấu trúc JSON dưới đây kế thừa 100% các trường cốt lõi trong **Báo cáo §4.1** (`sender_id`, `recipient_id`, `ephemeral_pubkey`, `iv`, `ciphertext`, `auth_tag`, `signature`) và bổ sung các trường siêu dữ liệu tối thiểu phục vụ phiên bản hóa, giải mã Offline Prekey và chống tấn công phát lại (Replay Attack):

```json
{
  "version": "1.0",
  "cipher_suite": "ECC-25519-CHACHA-v1",
  "message_id": "019ab34c-7d1e-7a20-9f11-4f9e2b118a01",
  "timestamp": "2026-11-30T08:30:00.123Z",
  "sender_id": "alice_uuid_01",
  "recipient_id": "bob_uuid_02",
  "prekey_ref": {
    "spk_id": 12,
    "opk_id": 47
  },
  "ephemeral_pubkey": "BASE64_ECDH_OR_X25519_PUBLIC_KEY",
  "iv": "BASE64_96BIT_OR_192BIT_NONCE",
  "ciphertext": "BASE64_ENCRYPTED_PAYLOAD",
  "auth_tag": "BASE64_128BIT_AEAD_TAG",
  "signature": "BASE64_ECDSA_OR_ED25519_SIGNATURE"
}
```

### Quy trình xử lý tại Client Nhận (Thứ tự bắt buộc — Fail-Closed)
1. **Kiểm tra cấu trúc & chống Replay:** Xác nhận schema hợp lệ, kiểm tra `message_id` chưa từng xuất hiện trong tập `seen_message_ids`, và kiểm tra cửa sổ thời gian `timestamp` hợp lệ.
2. **Xác minh chữ ký số trước khi giải mã (Verify-before-Decrypt):** Lấy `ik_pub` của `sender_id` → tái tạo `SigningInput` → xác minh `signature`. Nếu sai → **hủy gói tin ngay, ghi cảnh báo bảo mật, không tiến hành ECDH/giải mã**.
3. **Xác thực khóa tạm thời:** Thực hiện PKV (P-256) hoặc kiểm tra X25519 (không toàn 0) với `ephemeral_pubkey`.
4. **Dẫn xuất khóa phiên:** Tra cứu khóa bí mật tương ứng `prekey_ref` (`spk_id`, `opk_id`) trong Client Keystore → tính ECDH/X25519 → `HKDF-SHA256` ra `K_enc`.
5. **Giải mã AEAD:** Giải mã `ciphertext` với `K_enc`, `iv`, `auth_tag` và `AAD`. Nếu xác thực `auth_tag` thất bại → **hủy gói tin, cảnh báo Tampering**.
6. **Hủy khóa dùng một lần:** Nếu tin nhắn dùng `opk_id`, lập tức xóa vĩnh viễn private key của `opk_id` khỏi Keystore cục bộ để đảm bảo Forward Secrecy.

---

## 6. Định Dạng Khóa & Tương Thích Chuẩn (Interoperability)

Để vượt qua **Kịch bản 3 — Báo cáo §4.2** (tương thích chéo OpenSSL ↔ Web Crypto API ↔ Python `cryptography`):
- **Public Key Export/Import:** Chuẩn **X.509 `SubjectPublicKeyInfo` (SPKI)** dạng PEM/DER (ngoài ra hỗ trợ Raw 32-byte cho X25519/Ed25519 trên wire để tối ưu băng thông).
- **Private Key Export/Import (chỉ dùng trong Crypto Lab / Backup có mã hóa mật khẩu):** Chuẩn **PKCS#8 (`PrivateKeyInfo`)** dạng PEM/DER.
- **ECDSA Signature Wire Encoding:** Hỗ trợ chuyển đổi tường minh giữa **Raw `(r || s)` 64 bytes (IEEE P1363 — mặc định Web Crypto API)** và **ASN.1 DER (mặc định OpenSSL / Python `cryptography`)** để xác minh chéo không lỗi định dạng.
