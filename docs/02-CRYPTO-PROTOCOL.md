# 02 — Đặc Tả Giao Thức Mật Mã ECC (Cryptographic Protocol Specification)

Tài liệu này định nghĩa chi tiết các bộ tham số toán học, thuật toán thỏa thuận khóa, dẫn xuất khóa, mã hóa xác thực (AEAD), chữ ký số, cấu trúc gói tin và các ràng buộc bảo mật bắt buộc khi triển khai.

---

## 1. Bộ Thuật Toán Hỗ Trợ (Cipher Suites)

Hệ thống hỗ trợ 2 bộ chuẩn 256-bit (tương đương mức an toàn **128-bit security strength** theo **NIST SP 800-57 Part 1 Rev. 5**) để phục vụ vận hành thực tế và đo lường đối sánh:

| Mã Suite (`cipher_suite`) | Trao đổi khóa (Key Agreement) | Chữ ký số (Signature) | Dẫn xuất khóa (KDF) | Mã hóa xác thực (AEAD) | Mục đích sử dụng |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`ECC-25519-CHACHA-v1`** *(Mặc định)* | **X25519** (Curve25519, RFC 7748) | **Ed25519** (EdDSA, RFC 8032) | HKDF-SHA256 (RFC 5869) | **ChaCha20-Poly1305** (RFC 8439, 96-bit Nonce, 128-bit Tag) | Hiệu năng phần mềm ổn định, constant-time tự nhiên, kháng Timing Attack & Invalid Curve Attack *(XChaCha20-Poly1305 192-bit giữ cho Phase 2)*. |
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
| **Identity Key (`IK_sign` & `IK_dh` tách biệt)** | Ed25519/X25519 & ECDSA/ECDH P-256 | Dài hạn (theo thiết bị, tái tạo khi reset trên máy mới) | `IndexedDB`: P-256 `CryptoKey (extractable: false)`; Curve25519 bọc bởi **Master Wrapping Key (`AES-256-GCM extractable: false`)** | Có 4 khóa công khai (`ik_25519_sign_pub`, `ik_25519_dh_pub`, `ik_p256_sign_pub`, `ik_p256_dh_pub`) |
| **Signed Prekey (`SPK`)** | X25519 & ECDH P-256 | Trung hạn (mỗi suite 1 khóa hoạt động trên bảng `signed_prekeys`) | `IndexedDB` (P-256 `extractable: false`; Curve25519 bọc bởi Master Key) | Có (`spk_id`, `spk_pub`, `spk_sig` ký bởi `IK_sign`) |
| **One-Time Prekeys (`OPK_i`)** | X25519 & ECDH P-256 | Khởi tạo **25 khóa/suite**; tự động nạp bù **20 khóa** khi còn `< 5`; xóa vĩnh viễn sau khi giải mã tin dùng tới nó | `IndexedDB` (đã bọc bảo vệ, xóa cục bộ qua `deleteConsumedOpkLocal`) | Có (`one_time_prekeys`, Server tiêu thụ nguyên tử `FOR UPDATE SKIP LOCKED`) |
| **Ephemeral Key (`EK`)** | X25519 hoặc ECDH P-256 | Tạm thời cho từng tin nhắn (đảm bảo Forward Secrecy) | RAM tại Client (`fill(0)` / hủy ngay sau dẫn xuất khóa) | Chỉ gửi phần public (`ephPub`) trong gói tin |

### Đo lường thời gian thực thi phía Client (Telemetry cho Báo cáo)
Mỗi lượt gửi/nhận tin nhắn trên trình duyệt ghi lại chính xác thời gian (`performance.now()`, đơn vị `ms`) của từng pha: `ecdhMs` (PKV/Clamping + nhân vô hướng + HKDF), `encryptMs`/`decryptMs` (AEAD + AAD), và `signMs`/`verifyMs` (ký/xác minh), chỉ lưu cục bộ ở Client để hiển thị trong Ngăn ổ khóa và xuất CSV/JSON báo cáo.

### 3.1. Xác thực Prekey Bundle & Tính Shared Secret (Chống MITM)
Khi **Alice** gửi tin cho **Bob** (dù Bob Online hay Offline):
1. Alice tải `PeerPrekeyBundle(Bob) = { userId, username, cipherSuite, keyVersion, ikSignPub, ikDhPub, spkId, spkPub, spkSig, opk? }` từ Server.
2. **Bước xác thực chống MITM (`verifyPeerPrekeyBundle`):** Alice tái tạo thông điệp nối có tiền tố độ dài 4-byte (`encodeLengthPrefixedParts`) gồm `["ECC-CHAT-SPK-v1", username.toLowerCase(), cipherSuite, String(spkId), spkPub]` và xác minh `spkSig` bằng `ikSignPub` của Bob. Nếu sai chữ ký → **từ chối (`ERR_MITM_PREKEY_SIGNATURE`)**.
3. Alice kiểm tra PKV (`validateP256PublicKeyBytes`) với P-256 hoặc kiểm tra độ dài chuẩn 32-byte (và clamping + chặn all-zero khi tính) với Curve25519 cho cả `ikDhPub`, `spkPub`, `opk.pubKey`.
4. Alice sinh cặp khóa tạm thời `EK_A = (ek_priv_A, ephPub)`.
5. Alice tính bí mật chung kết hợp xác thực định danh + Forward Secrecy (Dual/Triple DH):
   - Tính $DH_{\text{IK}} = \text{ECDH}(IK_{dh,priv,A}, IK_{dh,pub,B})$ và $DH_{\text{SPK}} = \text{ECDH}(ek_{priv,A}, SPK_{pub,B})$.
   - Nếu có `opk` trên Server:
     $$DH_{\text{OPK}} = \text{ECDH}(ek_{priv,A}, OPK_{pub,B}), \quad \text{IKM} = DH_{\text{IK}} \parallel DH_{\text{SPK}} \parallel DH_{\text{OPK}}$$
   - Nếu kho `OPK` tạm cạn (`opk: null` — fallback an toàn):
     $$\text{IKM} = DH_{\text{IK}} \parallel DH_{\text{SPK}}$$
   *(Mọi mảng byte tạm thời `ek_priv_A`, `DH_*`, `IKM`, `encKey` đều được xóa sạch bộ nhớ bằng `.fill(0)` ngay sau khi dùng xong).*

### 3.2. Dẫn Xuất Khóa Phiên Bằng HKDF-SHA256 (RFC 5869)
Tuyệt đối không dùng trực tiếp tọa độ $x_S$ làm khóa mã hóa. Client đưa `IKM` qua **HKDF-SHA256 (`@noble/hashes/hkdf`)**:

- **Extract & Expand (`deriveMessageEncryptionKey`):**
  $$\text{PRK} = \text{HMAC-SHA256}(\text{salt} = \mathbf{0}^{32}, \text{IKM})$$
  $$K_{enc} = \text{HKDF-Expand}\Big(\text{PRK}, \text{info} = \text{"ECC-E2EE-CHAT-MSG-v1|"} \parallel \text{suite} \parallel \text{"|"} \parallel \text{msgId}, L = 32\text{ bytes}\Big)$$
  Mỗi tin nhắn mang một `msgId` (UUIDv4) và `EK_A` hoàn toàn mới nên sinh ra khóa `K_enc` (256-bit) duy nhất cho đúng tin nhắn đó. *(Cơ chế Symmetric Chain Key `K_chain` / Double Ratchet giữ cho nâng cấp Phase 2).*

---

## 4. Mã Hóa Xác Thực (AEAD) & Ký Số Gói Tin

### 4.1. Quy tắc AEAD (Encrypt-with-AAD)
- **AES-256-GCM (NIST SP 800-38D):**
  - Khóa: 256-bit (`K_enc` riêng từng tin nhắn).
  - IV / Nonce: **96-bit (12 bytes)** sinh ngẫu nhiên từ CSPRNG cho mỗi tin nhắn dưới khóa `K_enc` duy nhất.
  - Auth Tag: **128-bit (16 bytes)**.
  - Giới hạn an toàn: Theo NIST SP 800-38D §8.3, một khóa duy nhất không dùng quá $2^{32}$ lần gọi với IV ngẫu nhiên; thiết kế hiện tại cấp khóa `K_enc` riêng cho mỗi tin nhắn nên không bao giờ tái sử dụng cặp `(K_enc, iv)`.
- **ChaCha20-Poly1305 (RFC 8439):**
  - Khóa: 256-bit (`K_enc`); Nonce: **96-bit (12 bytes)** ngẫu nhiên; Auth Tag: **128-bit (16 bytes)**.
  - Thực thi hằng thời gian (ARX constant-time), tránh rò rỉ cache-timing trên thiết bị không có AES-NI / ARMv8 Crypto Extensions. *(Biến thể XChaCha20-Poly1305 192-bit Nonce dành cho Phase 2).*
- **Ràng buộc dữ liệu liên kết (AAD — Binary Length-Prefixed Canonical Encoding):**
  Mọi phép mã hóa AEAD **bắt buộc** truyền chuỗi byte `AAD` chuẩn hóa bởi `buildCanonicalAadBytes` (ghép tiền tố độ dài 4-byte big-endian chống nhập nhằng ranh giới trường):
  $$\text{AAD} = \text{LengthPrefixed}(\text{"ECC-CHAT-AAD-v1"}, v, \text{suite}, \text{msgId}, \text{senderId}, \text{recipientId}, \text{ephPub}, \text{spkId}, \text{opkId} \lor \text{"none"})$$
  *Ý nghĩa:* Nếu kẻ tấn công hoặc Server cố sửa `senderId`, `recipientId`, `msgId` hoặc tráo đổi `ephPub` trên gói tin hợp lệ của người khác, kiểm tra `authTag` và chữ ký số sẽ lập tức thất bại.

### 4.2. Quy tắc Ký Số (Encrypt-then-Sign)
Sau khi có `(iv, ciphertext, authTag)`, Client gửi dùng khóa ký định danh (`IK_sign_A`) để ký lên chuỗi byte chuẩn hóa có tiền tố độ dài 4-byte (`buildEnvelopeSignatureInput`):
$$\text{SigningInput} = \text{LengthPrefixed}(\text{"ECC-CHAT-ENV-SIG-v1"}, \text{AAD}, \text{iv}, \text{ciphertext}, \text{authTag})$$

- **Với ECDSA P-256:**
  - Trên trình duyệt Web Crypto API sử dụng CSPRNG của OS (`crypto.subtle.sign`) và chuẩn hóa **Low-S** ($s \le n/2$) chống malleability; trên Python Lab kiểm thử đối chứng RFC 6979 (`crypto-lab/ecdsa_nonce_reuse_poc.py`).
  - Không bao giờ dùng hàm băm có độ dài bit nhỏ hơn bậc đường cong $n$ (bài học từ lỗ hổng **PuTTY CVE-2024-31497** trên P-521 dùng SHA-512 gây lệch 9 bit MSB và bị bẻ khóa qua HNP chỉ với 58–60 chữ ký).
- **Với Ed25519 (RFC 8032):**
  - Tự động sinh nonce tất định $r = \text{SHA-512}(h_{32..63} \parallel m)$ và áp dụng quy luật cộng điểm hoàn chỉnh, xác minh chặt với `{ zip215: false }`.
  - **Phòng thủ Double Public Key Oracle (`arXiv:2308.15009`):** Hàm `signWithEd25519KeyPair(keyPair, message)` nhận đối tượng `Ed25519KeyPair` khép kín và tự tái dẫn xuất `ed25519.getPublicKey(privateKey)` đối chiếu hằng thời gian với `keyPair.publicKey` trước khi ký; **cấm** nhận tham số `pubKey` rời từ bên ngoài.

---

## 5. Đặc Tả Cấu Trúc Gói Tin E2EE (Wire Format — 15 Trường Thực Tế `e2eeEnvelopeSchema`)

Cấu trúc JSON chuẩn kiểm tra bằng Zod tại `src/lib/protocol/schemas.ts` (giới hạn kích thước khung `MAX_ENVELOPE_BYTES = 65_536` bytes):

```json
{
  "v": 1,
  "suite": "ECC-25519-CHACHA-v1",
  "msgId": "019ab34c-7d1e-4a20-9f11-4f9e2b118a01",
  "senderId": "11111111-1111-4111-8111-111111111111",
  "recipientId": "22222222-2222-4222-8222-222222222222",
  "senderIkSignPub": "BASE64_ED25519_OR_P256_ECDSA_PUBLIC_KEY",
  "senderIkDhPub": "BASE64_X25519_OR_P256_ECDH_PUBLIC_KEY",
  "ephPub": "BASE64_EPHEMERAL_PUBLIC_KEY",
  "spkId": 1,
  "opkId": 1,
  "iv": "BASE64_96BIT_IV_NONCE",
  "ciphertext": "BASE64_ENCRYPTED_PAYLOAD",
  "authTag": "BASE64_128BIT_AEAD_TAG",
  "sig": "BASE64_ED25519_OR_ECDSA_LOW_S_SIGNATURE",
  "sentAt": "2026-12-11T08:30:00.123Z"
}
```

### Quy trình xử lý tại Client Nhận (Thứ tự bắt buộc — Fail-Closed)
1. **Kiểm tra định danh & ghim khóa:** Xác nhận `envelope.recipientId === recipientKeys.userId` và đối chiếu `envelope.senderIkSignPub` với khóa đã ghim (`PinnedPeerIdentity`) nếu có.
2. **Chống phát lại (`ReplayGuard`):** Kiểm tra `msgId` chưa từng xuất hiện trong tập `seen` tối đa `5.000` phần tử (`ERR_REPLAY_DETECTED`).
3. **Xác minh chữ ký số trước khi giải mã (Verify-before-Decrypt):** Tái tạo `AAD` và `SigningInput` → xác minh `sig` bằng `senderIkSignPub`. Nếu sai → **hủy gói tin ngay (`ERR_SIGNATURE_VERIFICATION_FAILED`), không tiến hành ECDH/giải mã**.
4. **Xác thực khóa tạm thời & Dẫn xuất khóa phiên:** Tra cứu khóa riêng `SPK` / `OPK` (nếu `opkId !== null`) → thực hiện PKV / kiểm tra X25519 all-zero → tính Dual/Triple DH → `HKDF-SHA256` ra `K_enc`.
5. **Giải mã AEAD:** Giải mã `ciphertext` với `K_enc`, `iv`, `authTag` và `AAD`. Nếu xác thực `authTag` thất bại → **hủy gói tin (`ERR_AEAD_AUTH_FAILED`)**.
6. **Hủy khóa dùng một lần:** Nếu tin nhắn dùng `opkId`, lập tức xóa khóa riêng của `opkId` khỏi Keystore cục bộ (`deleteConsumedOpkLocal`) và lưu bản mã hóa cập nhật.

---

## 6. Định Dạng Khóa & Tương Thích Chuẩn (Interoperability)

Để vượt qua **Kịch bản 3 — Báo cáo §4.2** (tương thích chéo OpenSSL ↔ Web Crypto API ↔ Python `cryptography`):
- **Public Key Export/Import:** Chuẩn **X.509 `SubjectPublicKeyInfo` (SPKI)** dạng PEM/DER (ngoài ra hỗ trợ Raw 32-byte cho X25519/Ed25519 trên wire để tối ưu băng thông).
- **Private Key Export/Import (chỉ dùng trong Crypto Lab / Backup có mã hóa mật khẩu):** Chuẩn **PKCS#8 (`PrivateKeyInfo`)** dạng PEM/DER.
- **ECDSA Signature Wire Encoding:** Hỗ trợ chuyển đổi tường minh giữa **Raw `(r || s)` 64 bytes (IEEE P1363 — mặc định Web Crypto API)** và **ASN.1 DER (mặc định OpenSSL / Python `cryptography`)** để xác minh chéo không lỗi định dạng.
