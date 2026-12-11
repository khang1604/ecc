# 03 — Kiến Trúc Hệ Thống, Cơ Sở Dữ Liệu & Hợp Đồng API (System Architecture)

## 1. Tổng Quan Kiến Trúc Zero-Knowledge Trên Vercel

Hệ thống vận hành theo mô hình **Zero-Trust / Zero-Knowledge Relay** trên **Next.js 15 App Router (Node.js 24 LTS, Vercel Fluid Compute)** triển khai tại **`https://ecc-rose.vercel.app`** (mã nguồn `https://github.com/khang1604/ecc`) kết hợp **Neon Postgres** (`DATABASE_URL` / `POSTGRES_URL`, không cần Redis): mọi tài sản mật mã nhạy cảm (Private Keys, Shared Secrets, Session Keys, Plaintext) chỉ tồn tại trong bộ nhớ và `IndexedDB` của trình duyệt (**Client**). Máy chủ Vercel chỉ làm 3 nhiệm vụ:
1. Quản lý định danh, phiên đăng nhập JWT (`HttpOnly; Secure; SameSite=Strict`) và SQL Rate Limit.
2. Lưu trữ & cấp phát `Identity Public Key` (cả 2 đường cong), `Signed Prekey` và `One-Time Prekeys` (Prekey Store).
3. Lưu bản mã vào bảng `messages` trên Neon Postgres và đẩy sự kiện theo thời gian thực qua **Server-Sent Events (`SSE`)** tới trình duyệt người nhận (tự reconnect kèm `Last-Event-ID` qua mốc `maxDuration = 300s`).

```mermaid
flowchart LR
    subgraph ClientA["Client Alice (Browser)"]
        UI_A["Chat 2 Cột & Ngăn Ổ Khóa Ẩn"]
        CRYPTO_A["Crypto Engine (Curve25519 & P-256 + Timing ms)"]
        KS_A["IndexedDB (Private Keys)"]
        UI_A --> CRYPTO_A
        CRYPTO_A <--> KS_A
    end

    subgraph Vercel["Vercel Hobby (Next.js App Router — Fluid Compute Node.js 24)"]
        API["REST Route Handlers (/api/v1/*)"]
        SSE["SSE Stream (/api/v1/messages/stream)"]
        DB[("Neon Postgres (@neondatabase/serverless): 5 bảng")]
        API <--> DB
        SSE <--> DB
    end

    subgraph ClientB["Client Bob (Browser)"]
        UI_B["Chat 2 Cột & Ngăn Ổ Khóa Ẩn"]
        CRYPTO_B["Crypto Engine (Verify-before-Decrypt + PKV)"]
        KS_B["IndexedDB (Private Keys)"]
        UI_B --> CRYPTO_B
        CRYPTO_B <--> KS_B
    end

    ClientA <-->|"HTTPS TLS 1.3 (JSend API)"| API
    SSE -->|"SSE EventSource (Auto-reconnect + Offline Sync)"| ClientB
    ClientB <-->|"HTTPS TLS 1.3 (JSend API + ACK)"| API
```

---

## 2. Luồng Tuần Tự Cốt Lõi (Sequence Flows)

### 2.1. Đăng ký tài khoản kép (Dual-Suite) & Xử lý thiết bị mới
1. Người dùng nhập đúng 2 trường: `username` và `password` (≥ 8 ký tự).
2. Client sinh đồng thời cả 2 bộ khóa (**Curve25519** + **NIST P-256**: `IK_sign`, `IK_dh`, `SPK` ký bởi `IK_sign`, lô **25 `OPK` mỗi suite**), lưu Private Keys cục bộ trong `IndexedDB` (`ecc_e2ee_keystore_v1` `DB_VERSION = 2`: P-256 `extractable: false`; Curve25519 bọc bằng **Master Wrapping Key `AES-256-GCM extractable: false`**).
3. Client gửi `username`, `password` và chỉ phần **Public Keys + chữ ký `spkSig`** qua `POST /api/v1/auth/register`. Server băm mật khẩu bằng `bcryptjs` (cost 12), lưu vào Neon Postgres và cấp JWT cookie `HttpOnly; Secure; SameSite=Strict`.
4. Nếu đăng nhập trên trình duyệt/máy mới chưa có Private Key trong `IndexedDB`, UI hiện hộp thoại 1 nút **Tạo khóa mới cho máy này** gọi `POST /api/v1/keys/reset` để thay bộ khóa công khai mới trên Neon và hiển thị cảnh báo đổi mã xác thực ở phía đối tác.

### 2.2. Khởi tạo phiên & Truyền tin (Online qua SSE & Offline qua Neon Queue)

```mermaid
sequenceDiagram
    participant Alice as Client Alice
    participant Vercel as Next.js + Neon Postgres
    participant Bob as Client Bob (Online/Offline)

    Note over Bob,Vercel: Bob đã nạp IK, SPK (có chữ ký) và lô OPK của cả 2 bộ khóa
    Alice->>Vercel: GET /api/v1/users/{bob_id}/prekey-bundle?suite=... (JWT Cookie)
    Vercel-->>Alice: { ik_pub_B, spk_id, spk_pub_B, spk_sig_B, opk_id?, opk_pub_B? } (OPK pop nguyên tử)

    Note over Alice: 1. Verify spk_sig_B bằng ik_pub_B<br/>2. PKV / X25519 check<br/>3. Sinh EK_A -> ECDH -> HKDF-SHA256 -> K_enc<br/>4. AEAD (+AAD) & ký gói bằng IK_A (đo ms từng bước)

    Alice->>Vercel: POST /api/v1/messages { E2EE Envelope }
    Vercel->>Vercel: Lưu nguyên Envelope vào bảng messages (status='SENT', seq)
    Vercel-->>Alice: 201 JSend { message_id, seq, status: 'SENT' } (1 dấu tích)

    alt Bob đang mở kết nối SSE (/api/v1/messages/stream)
        Vercel-->>Bob: SSE event: message { seq, E2EE Envelope }
    else Bob đang Offline
        Note over Bob,Vercel: Khi Bob mở lại web / EventSource tự reconnect kèm Last-Event-ID
        Bob->>Vercel: GET /api/v1/messages/stream?afterSeq=... (hoặc GET /api/v1/messages)
        Vercel-->>Bob: Đẩy tuần tự toàn bộ bản mã đang chờ (max 100/batch)
    end

    Note over Bob: 1. Check recipient & ReplayGuard<br/>2. Verify signature bằng senderIkSignPub<br/>3. PKV / X25519 check<br/>4. Lấy SPK_B/OPK_B -> ECDH -> HKDF -> AEAD Decrypt<br/>5. Xóa vĩnh viễn OPK_B đã dùng
    Bob->>Vercel: POST /api/v1/messages/ack { messageIds }
    Vercel->>Vercel: Cập nhật messages.status = 'DELIVERED' (2 dấu tích xanh)
```

---

## 3. Lược Đồ Cơ Sở Dữ Liệu (5 Bảng Neon Postgres — Zero-Knowledge)

Cơ sở dữ liệu trên Neon Postgres (`@neondatabase/serverless` Parameterized SQL thuần, **0 cột lưu khóa riêng tư hoặc bản rõ**):

```mermaid
erDiagram
    USERS ||--o{ SIGNED_PREKEYS : "owns"
    USERS ||--o{ ONE_TIME_PREKEYS : "uploads"
    USERS ||--o{ MESSAGES : "sends_or_receives"

    USERS {
        uuid id PK
        varchar username UK
        text password_hash "bcryptjs cost 12"
        text ik_25519_sign_pub
        text ik_25519_dh_pub
        text ik_p256_sign_pub
        text ik_p256_dh_pub
        int key_version
        timestamptz last_seen_at
        timestamptz created_at
    }

    SIGNED_PREKEYS {
        uuid user_id PK_FK
        varchar cipher_suite PK "ECC-25519-CHACHA-v1 | ECC-P256-AESGCM-v1"
        int spk_id
        text spk_pub
        text spk_sig "Signed by IK_sign"
        timestamptz updated_at
    }

    ONE_TIME_PREKEYS {
        bigserial id PK
        uuid user_id FK
        varchar cipher_suite
        int opk_id
        text opk_pub
        boolean consumed
        timestamptz created_at
        timestamptz consumed_at
    }

    MESSAGES {
        bigserial seq UK
        uuid id PK
        uuid sender_id FK
        uuid recipient_id FK
        varchar cipher_suite
        jsonb envelope "15-field signed E2EE JSON"
        varchar status "SENT | DELIVERED"
        timestamptz created_at
        timestamptz delivered_at
    }

    RATE_LIMITS {
        varchar bucket_key PK
        int hit_count
        timestamptz window_reset_at
    }
```

### Lưu ý vận hành dữ liệu
- **Lazy DB Initialization & Runtime Schema (An toàn Build Next.js):** Khởi tạo kết nối bằng hàm `getSql()` lười (lazy singleton) đọc `process.env.DATABASE_URL ?? process.env.POSTGRES_URL` (`8000 ms` timeout) và gọi `ensureSchema()` tạo 5 bảng + 3 chỉ mục trong runtime — tuyệt đối không khởi tạo ở top-level module và không dùng JS `Proxy`.
- **Atomic OPK Pop:** Khi Alice lấy Prekey Bundle của Bob cho `suite` tương ứng, Server thực hiện truy vấn SQL nguyên tử (`UPDATE one_time_prekeys SET consumed = TRUE, consumed_at = NOW() WHERE id = (SELECT id FROM one_time_prekeys WHERE user_id = $1 AND cipher_suite = $2 AND consumed = FALSE ORDER BY opk_id ASC LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING opk_id, opk_pub`) để loại bỏ race condition.
- **Lưu trữ Zero-Knowledge trong `messages`:** Chỉ lưu `envelope` JSONB đã mã hóa để phục vụ đồng bộ SSE/Offline và hiển thị bằng chứng trực tiếp trong Ngăn ổ khóa (`GET /api/v1/messages/audit`); **100% truy vấn dùng Parameterized Queries** (kiểm chứng tự động `$1..$N` liên tiếp trong Vitest) và giới hạn phân trang `LIMIT <= 100`.

---

## 4. Hợp Đồng Giao Tiếp (REST API & SSE Realtime)

### 4.1. Chuẩn phản hồi REST (JSend Envelope)
- **Thành công:** `{"success": true, "data": { ... }, "message": "..."}`
- **Thất bại:** `{"success": false, "error": {"code": "ERROR_CODE", "message": "...", "details": null}}`

### 4.2. Danh sách Endpoint REST (`/api/v1`)

| Method | Endpoint | Xác thực | Rate Limit (SQL) | Mô tả & Kiểm soát bảo mật |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/auth/register` | Public | 5 req / 15 phút / IP | Đăng ký (`username`, `password`) kèm 25 OPK & khóa công khai cả 2 bộ (`Curve25519` & `NIST P-256`). |
| `POST` | `/auth/login` | Public | 5 fails / 15 phút | Xác thực mật khẩu `bcryptjs` (cost 12), cấp JWT cookie `HttpOnly; Secure; SameSite=Strict`. |
| `POST` | `/auth/logout` & `GET /auth/me` | JWT Cookie | Không giới hạn | Đăng xuất xóa cookie hoặc kiểm tra phiên hiện tại + `keyVersion` để phát hiện đổi khóa. |
| `GET` | `/users` | JWT Cookie | Không giới hạn | Tìm danh bạ theo `@username` (chỉ trả `id`, `username`, public signing keys, `keyVersion`, `lastSeenAt`, `limit <= 100`). |
| `GET` | `/users/:userId/prekey-bundle` | JWT Cookie | 30 req / phút / user | Trả `ikSignPub`, `ikDhPub`, `spkId`, `spkPub`, `spkSig` và tiêu thụ nguyên tử 1 `OPK` theo `suite`. |
| `POST` | `/keys/prekeys` & `POST /keys/reset` | JWT Cookie | 10 req / phút / user | Nạp thêm lô 20 OPK hoặc cập nhật bộ khóa mới khi đăng nhập thiết bị mới (`userId` lấy từ JWT chống BOLA). |
| `POST` | `/messages` & `GET /messages` | JWT Cookie | 120 req / phút (POST) | Gửi bản mã E2EE Envelope (≤ 64 KB, kiểm tra `envelope.senderId === jwt.sub`) hoặc tải tin chờ/lịch sử bản mã (`limit <= 100`). |
| `POST` | `/messages/ack` | JWT Cookie | Không giới hạn | Người nhận xác nhận danh sách `{ messageIds }` (`recipient_id === jwt.sub`) → chuyển `status = 'DELIVERED'`. |
| `GET` | `/messages/audit` | JWT Cookie | Không giới hạn | Trả bản ghi JSONB gốc trên bảng `messages` của chính user (`sender_id = jwt.sub OR recipient_id = jwt.sub`) để chiếu chứng minh Zero-Knowledge trong Ngăn ổ khóa. |
| `GET` | `/messages/stream` | JWT Cookie | `maxDuration = 300s` | **SSE Realtime Stream** (`ReadableStream`, `text/event-stream`) đẩy sự kiện tin mới theo `seq`, hỗ trợ `Last-Event-ID`. |
| `GET` | `/health` | Public | Không giới hạn | Kiểm tra sống (`SELECT 1`) trả JSend `{ status: 'ok', runtime: 'nodejs' }` không lộ thông tin nhạy cảm. |

---

## 5. Kiến Trúc Phía Client & Quy Tắc Ngôn Từ Giao Diện

Client được tách thành 4 lớp độc lập (UI không bao giờ gọi trực tiếp phép toán mật mã, và tuân thủ chặt **Quy tắc ngôn từ tự nhiên** trong `AGENTS.md §5`):
1. **Minimal Messenger UI & Hidden Lock Drawer:** Màn hình Đăng nhập + Chat 2 cột (100% tiếng Việt tự nhiên, không dấu `()` thừa); Ngăn ổ khóa ẩn chỉ giữ đúng 5 thuật ngữ cốt lõi (`ECDH`, `ECDSA`, `AES-256`, `NIST P-256`, `Curve25519`), hiển thị thẻ dữ liệu máy chủ 4 mục + nút gấp gọn `Xem dữ liệu gốc`, 2 nút thử cô lập (`Thử sửa bản mã`, `Thử giả mạo khóa`), Mã xác thực 60 chữ số (32 vòng SHA-256) + ma trận QR SVG `21×21`, và Menu `☰` đổi đường cong / xuất CSV & JSON.
2. **Protocol & Telemetry Manager (`protocol.ts`, `message-sync.ts`, `safety-number.ts`):** Kiểm tra `PeerPrekeyBundle`, theo dõi anti-replay (`ReplayGuard`, tối đa `5.000` `msgId`), tự động nạp bù **20 OPK** khi còn `< 5`, quản lý SSE `EventSource` auto-reconnect, và ghi nhận số liệu `performance.now()` (`ms`) phục vụ báo cáo.
3. **Crypto Adapter Layer:**
   - `curve25519-adapter.ts`: `@noble/curves` + `@noble/ciphers` (`X25519` clamping & all-zero check + `Ed25519` sealed `KeyPair` chống `arXiv:2308.15009`, `zip215: false` + `ChaCha20-Poly1305` 96-bit Nonce).
   - `p256-adapter.ts`: Web Crypto API (`ECDH`, `ECDSA`, `HKDF`, `AES-256-GCM`) + kiểm tra **PKV SP 800-56A** bằng `BigInt` + chuẩn hóa **Low-S**.
4. **Secure Keystore Layer (`keystore.ts` + `keystore-wrap.ts`, `IndexedDB v2`):** Lưu `CryptoKey` với thuộc tính `extractable: false` cho khóa P-256, và mã hóa bọc toàn bộ khóa bí mật Curve25519 bằng **Master Wrapping Key (`AES-256-GCM extractable: false`, `AAD = ECC-KEYSTORE-WRAP-v1:<userId>`)** trước khi ghi vào `IndexedDB` (tự động migrate bản ghi v1 nếu có).
