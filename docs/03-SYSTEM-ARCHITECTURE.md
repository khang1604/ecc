# 03 — Kiến Trúc Hệ Thống, Cơ Sở Dữ Liệu & Hợp Đồng API (System Architecture)

## 1. Tổng Quan Kiến Trúc Zero-Knowledge Trên Vercel

Hệ thống vận hành theo mô hình **Zero-Trust / Zero-Knowledge Relay** trên **Next.js App Router (Node.js 24 LTS, Vercel Fluid Compute)** kết hợp **Neon Postgres** duy nhất (`1` biến `DATABASE_URL`, không cần Redis): mọi tài sản mật mã nhạy cảm (Private Keys, Shared Secrets, Session Keys, Plaintext) chỉ tồn tại trong bộ nhớ và `IndexedDB` của trình duyệt (**Client**). Máy chủ Vercel chỉ làm 3 nhiệm vụ:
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
2. Client sinh đồng thời cả 2 bộ khóa (**Curve25519** + **NIST P-256**: `IK`, `SPK` ký bởi `IK`, lô 20–50 `OPK`), lưu Private Keys cục bộ trong `IndexedDB` (`extractable: false` cho P-256).
3. Client gửi `username`, `password` và chỉ phần **Public Keys + chữ ký `spk_sig`** qua `POST /api/v1/auth/register`. Server băm mật khẩu bằng `bcryptjs`, lưu vào Neon Postgres và cấp JWT cookie `HttpOnly`.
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

    Note over Bob: 1. Kiểm tra replay (message_id)<br/>2. Verify signature bằng ik_pub_A<br/>3. PKV với ephemeral_pubkey<br/>4. Lấy SPK_B/OPK_B -> ECDH -> HKDF -> AEAD Decrypt<br/>5. Xóa vĩnh viễn OPK_B đã dùng
    Bob->>Vercel: POST /api/v1/messages/ack { message_id }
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
        varchar password_hash "bcryptjs"
        text ik_25519_pub
        varchar ik_25519_fp
        text ik_p256_pub
        varchar ik_p256_fp
        int key_version
        timestamptz created_at
        timestamptz last_seen_at
    }

    SIGNED_PREKEYS {
        bigserial id PK
        uuid user_id FK
        varchar suite "ECC-25519-CHACHA-v1 | ECC-P256-AESGCM-v1"
        int spk_id
        text public_key
        text signature "Signed by IK"
        boolean is_active
        timestamptz created_at
    }

    ONE_TIME_PREKEYS {
        bigserial id PK
        uuid user_id FK
        varchar suite
        int opk_id
        text public_key
        boolean is_consumed
        timestamptz created_at
        timestamptz consumed_at
    }

    MESSAGES {
        bigserial seq PK
        uuid message_id UK
        uuid sender_id FK
        uuid recipient_id FK
        jsonb envelope "Full signed E2EE JSON packet"
        varchar status "SENT | DELIVERED"
        timestamptz created_at
        timestamptz delivered_at
    }

    RATE_LIMITS {
        varchar bucket_key PK
        int hits
        timestamptz reset_at
    }
```

### Lưu ý vận hành dữ liệu
- **Lazy DB Initialization (An toàn Build Next.js):** Khởi tạo kết nối bằng hàm `getSql()` lười (lazy singleton) gọi `neon(process.env.DATABASE_URL!)` trong runtime — tuyệt đối không khởi tạo ở top-level module và không dùng JS `Proxy`.
- **Atomic OPK Pop:** Khi Alice lấy Prekey Bundle của Bob cho `suite` tương ứng, Server thực hiện truy vấn SQL nguyên tử (`UPDATE one_time_prekeys SET is_consumed = true, consumed_at = NOW() WHERE id = (SELECT id FROM one_time_prekeys WHERE user_id = $1 AND suite = $2 AND is_consumed = false ORDER BY opk_id ASC LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING opk_id, public_key`) để loại bỏ race condition.
- **Lưu trữ Zero-Knowledge trong `messages`:** Chỉ lưu `envelope` JSONB đã mã hóa để phục vụ đồng bộ SSE/Offline và hiển thị bằng chứng trực tiếp trong Ngăn ổ khóa (`GET /api/v1/messages/audit`); **100% truy vấn dùng Parameterized Queries** và giới hạn phân trang `LIMIT <= 100`.

---

## 4. Hợp Đồng Giao Tiếp (REST API & SSE Realtime)

### 4.1. Chuẩn phản hồi REST (JSend Envelope)
- **Thành công:** `{"success": true, "data": { ... }, "message": "..."}`
- **Thất bại:** `{"success": false, "error": {"code": "ERROR_CODE", "message": "...", "details": null}}`

### 4.2. Danh sách Endpoint REST (`/api/v1`)

| Method | Endpoint | Xác thực | Rate Limit (SQL) | Mô tả & Kiểm soát bảo mật |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/auth/register` | Public | 5 req / 15 phút / IP | Đăng ký (`username`, `password`) kèm khóa công khai cả 2 bộ (`Curve25519` & `NIST P-256`). |
| `POST` | `/auth/login` | Public | 5 fails / 15 phút | Xác thực mật khẩu `bcryptjs`, cấp JWT cookie `HttpOnly; Secure; SameSite=Strict`. |
| `POST` | `/auth/logout` & `GET /auth/me` | JWT Cookie | 60 req / phút | Đăng xuất xóa cookie hoặc kiểm tra phiên hiện tại + `key_version` để phát hiện đổi khóa. |
| `GET` | `/users` | JWT Cookie | 60 req / phút | Tìm danh bạ theo `@username` (chỉ trả `id`, `username`, fingerprints, trạng thái hoạt động gần đây, `limit <= 100`). |
| `GET` | `/users/:userId/prekey-bundle` | JWT Cookie | 30 req / phút / user | Trả `IK_pub`, `SPK_pub`, `SPK_sig` và tiêu thụ nguyên tử 1 `OPK_pub` theo `suite`. |
| `POST` | `/keys/prekeys` & `POST /keys/reset` | JWT Cookie | 10 req / phút | Nạp thêm lô OPK hoặc cập nhật bộ khóa mới khi đăng nhập thiết bị mới (`user_id` lấy từ JWT chống BOLA). |
| `POST` | `/messages` & `GET /messages` | JWT Cookie | 120 req / phút | Gửi bản mã E2EE Envelope (≤ 64 KB, kiểm tra `envelope.sender_id === jwt.sub`) hoặc tải tin chờ/lịch sử bản mã (`limit <= 100`). |
| `POST` | `/messages/ack` | JWT Cookie | 120 req / phút | Người nhận xác nhận đã giao & giải mã (`recipient_id === jwt.sub`) → chuyển `status = 'DELIVERED'`. |
| `GET` | `/messages/audit` | JWT Cookie | 60 req / phút | Trả bản ghi JSONB gốc trên bảng `messages` của chính user (`sender_id = jwt.sub OR recipient_id = jwt.sub`) để chiếu chứng minh Zero-Knowledge trong Ngăn ổ khóa. |
| `GET` | `/messages/stream` | JWT Cookie | N/A | **SSE Realtime Stream** (`ReadableStream`, `text/event-stream`) đẩy sự kiện tin mới theo `seq` và tự đóng sạch trước `maxDuration`. |
| `GET` | `/health` | Public | N/A | Kiểm tra sống (`SELECT 1`) không lộ thông tin stack/version. |

---

## 5. Kiến Trúc Phía Client & Quy Tắc Ngôn Từ Giao Diện

Client được tách thành 4 lớp độc lập (UI không bao giờ gọi trực tiếp phép toán mật mã, và tuân thủ chặt **Quy tắc ngôn từ tự nhiên** trong `AGENTS.md §5`):
1. **Minimal Messenger UI & Hidden Lock Drawer:** Màn hình Đăng nhập + Chat 2 cột (100% tiếng Việt tự nhiên, không dấu `()` thừa); Ngăn ổ khóa ẩn chỉ giữ đúng 5 thuật ngữ cốt lõi (`ECDH`, `ECDSA`, `AES-256`, `NIST P-256`, `Curve25519`), hiển thị thẻ dữ liệu máy chủ 4 mục + nút gấp gọn `Xem dữ liệu gốc`, 2 nút thử cô lập (`Thử sửa bản mã`, `Thử giả mạo khóa`), Mã xác thực 60 chữ số + QR, và Menu `☰` đổi đường cong / xuất CSV & JSON.
2. **Protocol & Telemetry Manager:** Kiểm tra `PrekeyBundle`, theo dõi anti-replay (`seen_message_ids`), tự động nạp bù OPK khi còn `< 10`, quản lý SSE `EventSource` auto-reconnect, và ghi nhận số liệu `performance.now()` (`ms`) phục vụ báo cáo.
3. **Crypto Adapter Layer:**
   - `Curve25519SuiteAdapter`: `@noble/curves` + `@noble/ciphers` (`X25519` clamping & all-zero check + `Ed25519` sealed `KeyPair` chống `arXiv:2308.15009` + `ChaCha20-Poly1305` / `XChaCha20-Poly1305`).
   - `P256SuiteAdapter`: Web Crypto API (`ECDH`, `ECDSA`, `HKDF`, `AES-256-GCM`) + kiểm tra **PKV SP 800-56A** tường minh + chuẩn hóa **Low-S**.
4. **Secure Keystore Layer (`IndexedDB`):** Lưu `CryptoKey` với thuộc tính `extractable: false` cho khóa P-256 và lưu tách biệt khóa Curve25519 trong `IndexedDB` của trình duyệt.
