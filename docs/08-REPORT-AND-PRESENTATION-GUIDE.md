# 08 — Cẩm Nang Đồng Bộ Báo Cáo, Thuyết Trình & Quay Chụp Demo Thực Tế

> Tài liệu chuẩn hóa dành cho **nhóm 3 thành viên** bảo vệ đồ án *"Ứng dụng Mật mã Đường cong Elliptic (ECC) trong Truyền tin Mã hóa Đầu cuối (E2EE) và Chữ ký số"*, đồng bộ 100% với bản web đang chạy thật tại **`https://ecc-rose.vercel.app`** và mã nguồn **`https://github.com/khang1604/ecc`**.

---

## Phần 1 — Rà Soát Chênh Lệch Trên 3 File Google Docs (và Notebook) So Với Web Thật

Trước khi hoàn thiện tài liệu nộp và slide bảo vệ, nhóm cần nắm chính xác những điểm đã khác giữa bản thiết kế cũ trên 3 Google Docs (lưu tại `Tab 1`) với hệ thống thật vừa triển khai và kiểm chứng:

| Tài liệu gốc (`Tab 1`) | Điểm lệch / Lỗi / Không còn liên quan | Thực tế trên Code & Web `https://ecc-rose.vercel.app` | Hướng xử lý đồng bộ |
| :--- | :--- | :--- | :--- |
| **[ECC-E2EE] Code Đồ án**<br>(`1jSkiZfM...XNSow`) | Mô tả monorepo `backend/` (Fastify + WebSocket + SQLite WAL + `Argon2id` + `ws-ticket` + `/api/v1/metrics`), 4 bảng DB (`offline_messages`), `canonicalJson`, JSON snake_case, `50` OPK, nút Replay trên UI, cờ `demoTamperMode` trên Server, tên file `ecc_math.py`, `nonce_reuse_poc.py`, `pytest`. | Full-stack **Next.js 15 App Router (Node.js 24 Fluid Compute)** + **Neon Postgres (5 bảng)** + **SSE Realtime (`Last-Event-ID`)** + `bcryptjs` + JWT Cookie `HttpOnly`; JSON **15 trường camelCase**; `AAD`/`Sig` nối **tiền tố độ dài 4-byte**; khởi tạo **25 OPK/suite** (nạp bù `20` khi `< 5`); UI có **2 nút thử cô lập Client** (`Thử sửa bản mã`, `Thử giả mạo khóa`), **không có** cửa hậu server hay nút Replay UI; `crypto-lab` gồm `ecc_fp_demo.py`, `ecdsa_nonce_reuse_poc.py`, `test_interop_openssl.py` (`unittest`), `benchmark_ecc.py`. | Mở tab mới **"Bản đồng bộ Web Vercel"** đóng vai trò cẩm nang kiến trúc, lệnh chạy, số liệu thực đo và kiểm chứng cho Người 3. |
| **Cả 3 Google Docs & Notebook** | Nhắc bộ mã thứ 3 **`ECC-25519-XCHACHA-v1` (`XChaCha20-Poly1305` 192-bit nonce)** và hướng dẫn Demo 1 chọn bộ mã này. | Hệ thống thật hỗ trợ đúng **2 bộ chuẩn**: **`ECC-25519-CHACHA-v1`** (`X25519` + `Ed25519` + **`ChaCha20-Poly1305` 96-bit**, mặc định) và **`ECC-P256-AESGCM-v1`** (`ECDH P-256` + `ECDSA P-256` + `AES-256-GCM`). | Gạt `XChaCha20-Poly1305` sang mục mở rộng Phase 2; Demo 1 dùng mặc định `ECC-25519-CHACHA-v1` (`Curve25519`). |
| **[ECC-E2EE] Báo cáo**<br>(`10-igUYaF...seIM`) | 1. Lỗi gõ thừa chữ dòng đầu (`...ECC & E2EE** cáo.`).<br>2. Mục **4.1** có tiêu đề chèn Mermaid nhưng khối sơ đồ bị bỏ trống.<br>3. Nêu `48` tài liệu tham khảo và giả định `k6` đã đo 10.000 vòng Python.<br>4. Ví dụ $\mathbb{F}_{17}$ ghi `d_A=5, d_B=7` còn code trước đây ghi `7, 11`. | 1. Đã bổ sung đầy đủ **Master Wrapping Key (`AES-256-GCM extractable: false`)** bọc Curve25519 trong `IndexedDB v2` (`keystore.ts`).<br>2. Đã chỉnh `ecc_fp_demo.py` & `ecdsa_nonce_reuse_poc.py` về đúng `d_A=5, d_B=7` khớp 100% Báo cáo Chương 2.<br>3. Đã chạy thật **Grafana k6 `v2.4.0`** (`docs/k6-results.json`).<br>4. Repo chuẩn hóa bộ **40 tài liệu tham khảo** (`docs/07-REFERENCES.md`). | Điền sơ đồ Kiến trúc & Tuần tự Next.js/Neon/SSE cho Mục 4.1; đưa bộ số liệu thật duy nhất (`benchmark-results.json` & `k6-results.json`) và bảng 10 hình chụp vào tab đồng bộ. |
| **[ECC-E2EE] Thuyết trình**<br>(`1KJBrlna...u43o0`) | 1. Kịch bản Demo 1–3 chạy `localhost`, bấm Replay UI, bật Server tamper toggle.<br>2. Slide 05–08 nhồi nhiều thuật ngữ quá sâu (`Jacobian 4M+4S`, `Montgomery XZ`, `HNP LLL/BKZ`, `Double Public Key Oracle`) lên slide chính khiến người thuyết trình dễ bị hỏi xoáy thuật ngữ lạ. | Giao diện chat tuân thủ nguyên tắc tiếng Việt tự nhiên, Ngăn ổ khóa chỉ giữ **5 thuật ngữ cốt lõi (`ECDH`, `ECDSA`, `AES-256`, `NIST P-256`, `Curve25519`)**. Demo chạy thật trực tiếp trên **`https://ecc-rose.vercel.app`**. | Rút gọn còn **14 Slide chính** xoay quanh 5 thuật ngữ cốt lõi + **3 Slide Phụ lục (`A1–A3`)** chứa công thức sâu để mở khi được hỏi; chia đều 3 chặng cho 3 thành viên. |
| **Nguồn Notebook (`d94b19b1`)** | Nhắc MLS RFC 9420, PQXDH + ML-KEM-1024, 100.000 VUs như một phần kiến trúc lớn. | Chỉ thuộc phạm vi nghiên cứu **Phase 2 (Định hướng mở rộng)**, không cài trong MVP Phase 1. | Khóa chặt ranh giới ngay ở Slide 03 và Phần Mở đầu Báo cáo để không bị hỏi "sao web chưa có chat nhóm MLS". |

---

## Phần 2 — Phân Vai Nhóm 3 Thành Viên & Kiến Thức Chung Bắt Buộc Nắm

Để cả 3 thành viên đều trả lời trơn tru dù hội đồng chỉ định bất kỳ ai:

| Thành viên | Phụ trách chính | Chặng Slide & Demo khi bảo vệ | Phần nắm bắt chéo bắt buộc |
| :--- | :--- | :--- | :--- |
| **Người 1** | **Thuyết trình, Slide & Quay chụp Demo** | **Slide 10–11 & 14:** Điều phối Live Demo trên `https://ecc-rose.vercel.app` + mở Neon Console + Kết luận. | Hiểu rõ cách đọc 4 mục trên thẻ DB Neon, lý do server không giải mã được, và ý nghĩa Safety Number 60 chữ số. |
| **Người 2** | **Viết Báo cáo 4 Chương & Toán học** | **Slide 01–05:** Mở đầu, Bài toán, Phạm vi MVP vs Phase 2, Toán học $\mathbb{F}_{17}$ & so sánh Curve25519 vs NIST P-256. | Nắm sơ đồ luồng Prekey + SSE và đọc được bảng kết quả `SEC-01..07`, `benchmark-results.json`, `k6-results.json`. |
| **Người 3** | **Code, Kiểm thử, Crypto Lab & k6** | **Slide 06–09 & 12–13:** Giao thức E2EE, Chữ ký số, Kiến trúc Vercel/Neon, Demo Terminal Python Nonce Reuse (`0.0367 ms`), Vitest & k6 5.000 VUs. | Giải thích được bằng ngôn ngữ bình dân vì sao chọn Curve25519 + NIST P-256 và ý nghĩa thực tế của Master Wrapping Key. |

### 6 Điểm Kiến Thức Cốt Lõi Cả 3 Thành Viên Phải Thuộc Lòng
1. **Zero-Knowledge nghĩa là gì?** Server Vercel và Neon Postgres chỉ thấy tên đăng nhập, khóa công khai và chuỗi JSON đã mã hóa; toàn bộ khóa bí mật nằm trong `IndexedDB v2` ở trình duyệt (P-256 khóa cứng `extractable: false`, Curve25519 được bọc bởi **Master Wrapping Key AES-256-GCM `extractable: false`**).
2. **Tại sao có tận 2 đường cong (`Curve25519` & `NIST P-256`)?** `Curve25519` khóa gọn `32 bytes`, chạy hằng thời gian tự nhiên; `NIST P-256` chuẩn hóa quốc tế, được Web Crypto API & OpenSSL tối ưu phần cứng (`ecp_nistz256`). Chạy song song để đối sánh thực nghiệm công bằng.
3. **Chống nghe lén, sửa tin và giả mạo bằng cách nào?** `ECDH`/`X25519` + `HKDF-SHA256` sinh khóa riêng cho từng tin → `AES-256-GCM` / `ChaCha20-Poly1305` (kèm `AAD`) bảo vệ nội dung → `ECDSA` / `Ed25519` ký gói tin (**Verify-before-Decrypt**: kiểm tra chữ ký xong mới giải mã).
4. **Chống gửi tin khi người nhận Offline ra sao?** Bob nạp sẵn `Signed Prekey` (ký bởi `IK`) và **25 `One-Time Prekeys`** lên Neon. Alice lấy 1 OPK theo giao dịch nguyên tử (`FOR UPDATE SKIP LOCKED`), mã hóa gửi lên bảng `messages` (`SENT`); Bob mở lại web sẽ nhận qua SSE `Last-Event-ID`, xóa OPK vừa dùng và ACK về `DELIVERED`.
5. **Nếu dùng lại số ngẫu nhiên $k$ khi ký ECDSA thì sao?** Chỉ cần 2 chữ ký chung $r$ là tính ngược ra $k$ và khóa bí mật $d_A$ ngay lập tức (`ecdsa_nonce_reuse_poc.py` đo trên P-256 mất **`0.0367 ms`**). Hệ thống phòng thủ bằng Ed25519 tất định (RFC 8032) và Web Crypto CSPRNG / RFC 6979.
6. **Tại sao số liệu Benchmark & k6 tách tầng?** Micro-benchmark `Python cryptography` (`0.0158–0.0943 ms`) đo hiệu năng thuật toán cùng tầng native; CSV/JSON trên web đo chi phí thực trên trình duyệt; **k6 5.000 VUs** đo năng lực định tuyến JSON + Zod của Server (`avg RTT = 4.76 ms`, `socket_errors = 0`).

---

## Phần 3 — Hướng Dẫn Hoàn Thiện Báo Cáo 4 Chương (Đồng Bộ Mục 4.1 & 4.3)

### 3.1. Sơ đồ kiến trúc điền vào chỗ trống Mục 4.1 (Báo cáo)
Thay thế khối Mermaid bị trống ở Doc 2 §4.1 bằng sơ đồ thực tế (chi tiết xem thêm tại `docs/03-SYSTEM-ARCHITECTURE.md`):

```mermaid
flowchart LR
    subgraph ClientA["Trình duyệt Alice (Client E2EE)"]
        UI_A["Chat Dark Minimal & Ngăn ổ khóa"]
        C_A["ECDH/X25519 -> HKDF -> AEAD (+AAD) -> Sign"]
        IDB_A["IndexedDB v2 (P-256 extractable:false + Curve25519 Master Wrapping Key)"]
        UI_A --> C_A <--> IDB_A
    end

    subgraph Cloud["Vercel Fluid Compute (Next.js 15 Node.js 24) + Neon Postgres"]
        API["REST API JSend (/api/v1/* + JWT HttpOnly + Rate Limit SQL)"]
        SSE["SSE Stream (/api/v1/messages/stream, maxDuration=300s)"]
        DB[("Neon Postgres 5 bảng: users, signed_prekeys, one_time_prekeys, messages, rate_limits")]
        API <--> DB
        SSE <--> DB
    end

    subgraph ClientB["Trình duyệt Bob (Client E2EE)"]
        UI_B["Chat Dark Minimal & Ngăn ổ khóa"]
        C_B["ReplayGuard -> Verify-before-Decrypt -> PKV -> AEAD Decrypt"]
        IDB_B["IndexedDB v2 (Master Wrapping Key + Xóa OPK đã dùng)"]
        UI_B --> C_B <--> IDB_B
    end

    ClientA <-->|"HTTPS / TLS"| API
    SSE -->|"SSE EventSource (Last-Event-ID)"| ClientB
    ClientB <-->|"HTTPS ACK / Audit"| API
```

### 3.2. Bộ số liệu chuẩn duy nhất đưa vào Chương 4 & Slide
- **Kiểm thử tự động:** Vitest **`17/17` pass** (`tests/crypto-security.test.ts` `11/11`, `tests/api-security.test.ts` `4/4`, `tests/ui-vocabulary.test.ts` `2/2`); `npm run typecheck` **0 lỗi**; `npm run build` **15 route sạch**; Python `unittest` **`2/2` pass** (`INT-01..04`); `ecdsa_nonce_reuse_poc.py` phục hồi `d_A` trong **`0.0367 ms`** (`SEC-06`).
- **Micro-benchmark Native (Windows 11, Ryzen 5 5500, Python 3.13.15, `docs/benchmark-results.json`):**
  - **Curve25519 / Ed25519:** KeyGen `0.0338 ms`, ECDH `0.0329 ms`, Sign `0.0334 ms`, Verify `0.0943 ms`, PubKey `32 B`, Sig `64 B`.
  - **NIST P-256:** KeyGen `0.0158 ms`, ECDH `0.0440 ms`, Sign `0.0241 ms`, Verify `0.0632 ms`, PubKey `65 B` raw (`33 B` nén / `91 B` SPKI), Sig `71 B` DER (`64 B` P1363).
  - **RSA-3072:** KeyGen `161.1246 ms`, Sign `1.5787 ms`, Verify `0.0411 ms`, PubKey `422 B`, Sig `384 B`.
  - **AEAD 16 KB:** AES-256-GCM `0.0047 ms` (`3.324,47 MB/s`) vs ChaCha20-Poly1305 `0.0073 ms` (`2.140,41 MB/s`).
- **Grafana k6 `v2.4.0` (`docs/k6-results.json`):**
  - **5.000 VUs Local WS Relay:** `6.734` attempted = `6.734` HTTP 101 (`100%`), đỉnh **`5.002` socket mở đồng thời** (sau test về `0`), **`1.357.253` gói E2EE** (`8.482,55 msg/s` TB phiên, nhịp đỉnh `~12.500 msg/s`), **`avg RTT = 4.76 ms`** (`p95 = 31 ms`, `p99 = 62 ms`), `ws_connecting p95 = 31.98 ms`, **`socket_errors = 0`**, **`malformed_messages = 0`**, RAM Node `42.20 MB` heap (`248.95 MB` RSS).
  - **Smoke Online Vercel (`https://ecc-rose.vercel.app`, 30 VUs):** `424/424` HTTP 200 JSend (`0.00%` lỗi, `socket_errors = 0`), `med = 498.13 ms`, `avg = 626.65 ms`, `p(95) = 1.731,22 ms` (độ trễ xuyên lục địa VN ↔ US East `iad1`).
- **Tài liệu tham khảo:** Thống nhất dùng đúng **40 tài liệu tham khảo chuẩn lọc** tại `docs/07-REFERENCES.md`.

---

## Phần 4 — Kịch Bản 14 Slide Chính (3 Chặng Cho 3 Người) + 3 Slide Phụ Lục

| Slide | Người trình bày | Tên Slide | Nội dung hiển thị gọn (tối đa ~30 từ/slide) | Thuật ngữ giữ gọn |
| :---: | :---: | :--- | :--- | :--- |
| **01** | Người 2 | Trang bìa | Tên đề tài, 3 thành viên, GVHD. Hook: *"Khóa 32 byte, ký nhanh hơn RSA hàng chục lần — Web Chat E2EE Zero-Knowledge chạy thật trên Vercel."* | Tên đề tài |
| **02** | Người 2 | Bài toán & Động lực | 4 trụ cột ATTT. Bất cập phân phối khóa đối xứng O(n²) và kích thước khóa RSA-3072 (422 B SPKI, KeyGen 161 ms) vs ECC (32 B, 0.03 ms). | `ECDH`, `ECDSA` |
| **03** | Người 2 | Phạm vi MVP vs Phase 2 | **Đã triển khai:** Chat 1-1 Online/Offline, song song `Curve25519` & `NIST P-256`, Crypto Lab Python, k6 5.000 VUs. **Phase 2:** Double Ratchet, Chat nhóm MLS, Hybrid PQC. | `Curve25519`, `NIST P-256` |
| **04** | Người 2 | Toán học ECC trên trường $\mathbb{F}_p$ | Đường cong Weierstrass $y^2 \equiv x^3 + ax + b \pmod p$, quy luật cộng điểm cát/tiếp tuyến, ví dụ số thật $\mathbb{F}_{17}$: $d_A=5, d_B=7 \Rightarrow S=(10,11)$. | Điểm sinh $G$, cấp $n$ |
| **05** | Người 2 | Đối sánh Curve25519 vs NIST P-256 | Bảng 4 dòng gọn: kích thước khóa (`32 B` vs `33 B` nén/`65 B` raw), thiết kế (`Montgomery` hằng thời gian vs `Weierstrass` cần kiểm tra điểm hợp lệ). | `Curve25519`, `NIST P-256` |
| **06** | Người 3 | Giao thức E2EE trên 1 tin nhắn | `ECDH`/`X25519` (trên `IK`, `SPK`, `OPK`, `EK`) → `HKDF-SHA256` → `AES-256-GCM` / `ChaCha20-Poly1305` kèm `AAD` → Chữ ký số (**Verify-before-Decrypt**). | `ECDH`, `ECDSA`, `AES-256` |
| **07** | Người 3 | An toàn khóa & Chữ ký số | Phân tách khóa ký & khóa trao đổi khóa; khóa tại trình duyệt (`extractable: false` + Master Wrapping Key AES-256); chữ ký xác định tránh lặp nonce $k$. | `ECDSA`, `AES-256` |
| **08** | Người 3 | Ma trận Phòng thủ Tấn công | Bảng 5 dòng *Lỗ hổng → Cách đồ án chặn*: Nghe lén, Sửa 1 bit (`Verify-before-Decrypt`), MITM (`SPK sig` + `Safety Number`), Điểm lỗi (`PKV`/`All-zero`), Lặp Nonce (`SEC-06`). | 5 thuật ngữ cốt lõi |
| **09** | Người 3 | Kiến trúc Vercel + Neon Postgres | Next.js 15 Fluid Compute + **5 bảng Neon Postgres** (`messages` lưu bản mã JSONB) + **SSE Realtime** đẩy tin tức thì & đồng bộ tin Offline qua Prekey Store. | Zero-Knowledge |
| **10** | Người 1 | Giao diện Web & Dữ liệu thật | Ảnh chụp 2 màn hình chat tối giản `alice`/`bob` + Ngăn ổ khóa (thời gian `ms`, thẻ DB 4 mục, 2 nút tự kiểm tra phía Client, 60 chữ số + QR). | 5 thuật ngữ cốt lõi |
| **11** | **Người 1** | **LIVE DEMO 1 & 2: Web Vercel & Neon DB** | Chuyển sang trình duyệt thật `https://ecc-rose.vercel.app` (2 cửa sổ `alice`/`bob` + Neon Console): chat Online/Offline, soi DB 0% plaintext, test 2 nút sửa bản mã/giả mạo khóa, đổi sang `NIST P-256` & tải CSV. | Live Demo 2p30 |
| **12** | **Người 3** | **LIVE DEMO 3: Crypto Lab & Kiểm thử** | Chuyển sang Terminal: chạy `ecc_fp_demo.py` ($\mathbb{F}_{17}$), `ecdsa_nonce_reuse_poc.py` (phục hồi $d_A$ trong `0.0367 ms`), + tổng hợp `17/17` Vitest & `2/2` OpenSSL Interop. | Live Demo 1p30 |
| **13** | Người 3 | Kết quả Benchmark & Chịu tải k6 | Biểu đồ đối sánh Python Native (`ECC vs RSA-3072`), CSV trình duyệt, và k6 5.000 VUs (**5.002** socket, **1,35 triệu** gói tin, **avg 4.76 ms**, **0** lỗi) + Smoke Vercel. | Số liệu thực đo |
| **14** | Người 1 | Kết luận, Hạn chế & Hướng phát triển | 3 đóng góp thực tiễn; nhìn thẳng giới hạn MVP (TOFU lần đầu, chưa có Double Ratchet/CSP nonce); hướng nâng cấp PQC; mời hội đồng Q&A. | AIDA Closing |

> **3 Slide Dự Phòng (Appendix — chỉ mở khi Hội đồng hỏi sâu):**
> - **Slide A1:** Tối ưu tọa độ chiếu (`Jacobian a=-3` `4M+4S` vs `Montgomery Ladder XZ`) và truy vết lịch sử seed `lrand48` của NIST P-256.
> - **Slide A2:** Lỗ hổng chữ ký nâng cao (**PuTTY CVE-2024-31497** HNP Lattice 58–60 chữ ký & **EdDSA Double Public Key Oracle** `arXiv:2308.15009`).
> - **Slide A3:** Giao thức nhóm **MLS RFC 9420 (`TreeKEM O(log N)`)** & **Hybrid PQC (`X-Wing = X25519 + ML-KEM-768`)** (+2.27 KB/handshake).

---

## Phần 5 — Cẩm Nang Quay & Chụp Demo Chi Tiết Từ A → Z (`alice` / `bob`)

### 5.1. Cảnh báo cực kỳ quan trọng về Trình duyệt khi quay Demo!
> [!IMPORTANT]
> **KHÔNG dùng cửa sổ Ẩn danh (Incognito) cho tài khoản `bob` khi quay kịch bản Offline (nhắn lúc Bob tắt máy rồi mở lại để Bob giải mã)!**
> - **Lý do kỹ thuật:** Cửa sổ Ẩn danh **xóa sạch `IndexedDB`** ngay khi bạn đóng tab/cửa sổ ẩn danh đó. Nếu đóng cửa sổ ẩn danh của `bob` rồi mở lại đăng nhập `bob`, trình duyệt không còn khóa bí mật cũ nên web sẽ kích hoạt đúng tính năng bảo mật *"Thiết bị mới chưa có khóa bí mật"* (`POST /api/v1/keys/reset`), **không** dùng để giải mã tin cũ gửi cho khóa trước đó.
> - **Cách chuẩn nhất:** Tạo **2 Browser Profile riêng biệt cố định** (ví dụ: **Profile 1 (`alice`)** và **Profile 2 (`bob`)** trên Brave hoặc Chrome, hoặc dùng **Chrome cho `alice`** + **Edge/Brave cho `bob`**). Khi đóng cửa sổ `bob` Profile 2, `IndexedDB` vẫn lưu nguyên trong máy; lúc mở lại `https://ecc-rose.vercel.app` trên Profile 2, `bob` sẽ tự nhận diện khóa cũ và giải mã ngay lập tức tin nhắn Offline `alice` gửi lúc `bob` vắng mặt!
> - **Chỉ dùng tab Ẩn danh** nếu muốn minh họa riêng kịch bản *"Đăng nhập ở một máy lạ chưa có khóa → Tạo khóa mới → Phía Alice hiện thanh cảnh báo đổi mã bảo mật"*.

### 5.2. Chuẩn bị trước khi bấm nút Quay / Chụp (Checklist 5 phút)
1. Đặt độ phân giải màn hình `1920×1080` (scale `100%` hoặc `125%` cho chữ rõ khi chiếu máy chiếu).
2. Chuẩn bị sẵn **4 cửa sổ**:
   - **Trình duyệt A (Profile thường):** `https://ecc-rose.vercel.app` (để nửa bên trái màn hình cho `alice`).
   - **Trình duyệt B (Profile thứ 2 tách biệt — KHÔNG ẩn danh):** `https://ecc-rose.vercel.app` (để nửa bên phải màn hình cho `bob`).
   - **Tab Neon Console:** Đăng nhập sẵn `https://console.neon.tech` → chọn dự án nối với Vercel → tab **Tables** (mở sẵn bảng `messages` và `users`).
   - **PowerShell Terminal:** Mở tại `c:\Project\ecc-e2ee-chat`, phóng chữ lên **18–20pt**, xóa sạch màn hình (`cls`).
3. Công cụ chụp/quay trên Windows 11:
   - Chụp ảnh từng vùng sắc nét: **`Win + Shift + S`** (Snipping Tool).
   - Quay video màn hình dự phòng: **OBS Studio** (`1080p 30fps`, Output `.mp4`) hoặc **`Win + Alt + R`** (Windows Game Bar — lưu ý OBS quay được cả chuyển cửa sổ sạch đẹp hơn Game Bar).

### 5.3. Quy trình Thao tác & Chụp Đủ 10 Ảnh (`Hinh_01` → `Hinh_10`)

Thực hiện tuần tự đúng **9 bước dưới đây**, mỗi bước gắn liền với ảnh chụp tương ứng để chèn vào Báo cáo & Slide:

- **Bước 1 — Đăng ký tài khoản mẫu sạch (`alice` và `bob`):**
  1. Trên **cửa sổ trái (`alice`)**, chọn tab **Tạo tài khoản**, nhập tên `alice`, mật khẩu `alice12345`, bấm **Tạo tài khoản**.
  2. Trên **cửa sổ phải (`bob`)**, chọn tab **Tạo tài khoản**, nhập tên `bob`, mật khẩu `bob12345`, bấm **Tạo tài khoản**. *(Trước khi bấm Tạo tài khoản ở `bob`, chụp lại màn hình form Đăng ký).*
  - 📸 **Chụp `Hinh_01_Dang_ky_tai_khoan.png`:** Màn hình Đăng nhập/Tạo tài khoản song song sạch tiếng Việt, không dấu `()` kỹ thuật rối mắt.

- **Bước 2 — Kết bạn tìm kiếm & Chat 2 tin giống hệt nhau (`Curve25519` mặc định):**
  1. Ở cửa sổ `alice`, gõ `bob` vào ô `Tìm kiếm người dùng...` → bấm chọn `bob`.
  2. Gửi tin 1: `Mat khau giao dich 123456` → đợi bên `bob` hiện ra và bên `alice` chuyển **2 dấu tích xanh**.
  3. Gửi tiếp tin 2 **y hệt nội dung**: `Mat khau giao dich 123456`.
  4. Gửi thêm 1 tin tiếng Việt có dấu để chứng minh Unicode UTF-8: `Bao cao doanh thu quy 4 dat 2,5 ty dong`.
  5. Phía `bob` nhắn trả lại `Da nhan du lieu an toan!`.
  - 📸 **Chụp `Hinh_02_Chat_hai_cua_so_realtime.png`:** Toàn cảnh 2 cửa sổ `alice` và `bob` song song hiển thị rõ 2 tin giống nhau và dấu tích xanh `DELIVERED`.

- **Bước 3 — Mở Ngăn Ổ Khóa Kiểm Chứng (Thời gian đo `ms` + Thẻ dữ liệu máy chủ):**
  1. Tại cửa sổ `alice`, bấm vào **biểu tượng ổ khóa xanh** ở góc trên bên phải đoạn chat (hoặc bấm trực tiếp vào một bong bóng tin nhắn).
  2. Ngăn trượt bên phải mở ra: cho thấy 3 thẻ thời gian (`ECDH`, `AES-256`, `Chữ ký số` tính bằng `ms`) và thẻ **4 mục bản mã trên máy chủ** (`Đường cong: Curve25519`, `Bản mã lưu trên máy chủ`, `Chữ ký số`, `Trạng thái`).
  3. Bấm mở nút **`Xem dữ liệu gốc`** để bung phần JSON 15 trường thật tải từ `GET /api/v1/messages/audit`.
  - 📸 **Chụp `Hinh_03_Ngan_o_khoa_va_du_lieu_goc.png`:** Ngăn ổ khóa đang mở cả bảng đo `ms`, thẻ 4 mục tiếng Việt và khung JSON gốc toàn chuỗi Base64.

- **Bước 4 — Soi Dữ Liệu Thật Trên Neon Postgres (Zero-Knowledge Proof):**
  1. Chuyển sang tab **Neon Console → Tables → `messages`**, bấm **Refresh**.
  2. Chọn hai dòng của 2 tin `Mat khau giao dich 123456` giống hệt nhau → chỉ rõ cột `cipher_suite = ECC-25519-CHACHA-v1`, cột `envelope` cho thấy `iv` và `ciphertext` và `sig` **khác nhau hoàn toàn** dù nội dung gốc giống hệt nhau, **0% chữ rõ**.
  3. Chụp thêm 1 ảnh chuyển sang bảng `users` (hoặc ghép cạnh): chỉ lưu `ik_25519_sign_pub`, `ik_25519_dh_pub`, `ik_p256_sign_pub`, `ik_p256_dh_pub`, `password_hash`, **0 cột khóa bí mật**.
  - 📸 **Chụp `Hinh_04_Neon_DB_Zero_Knowledge.png`:** Bảng `messages` (và `users`) trong Neon Console khoanh đỏ cột `cipher_suite`, `iv`, `ciphertext`, `sig`, `status = DELIVERED`.

- **Bước 5 — Bấm 2 Nút Kiểm Tra An Toàn Cô Lập Phía Trình Duyệt:**
  1. Quay lại Ngăn ổ khóa của `alice`: bấm nút **`Thử sửa bản mã`** (mô phỏng đảo 1 bit trong RAM trình duyệt → hiện thẻ báo đã chặn kèm thời gian kiểm tra `ms`).
  2. Bấm tiếp nút **`Thử giả mạo khóa`** (mô phỏng tráo `Signed Prekey` giả → hiện thẻ báo đã chặn kèm thời gian `ms`).
  - 📸 **Chụp `Hinh_05_Mo_phong_sua_ban_ma_va_gia_mao_khoa.png`:** Hai kết quả chặn thành công ngay trong Ngăn ổ khóa.

- **Bước 6 — So Khớp Mã Xác Thực 60 Chữ Số & QR (Chống MITM lần đầu):**
  1. Mở Ngăn ổ khóa ở **CẢ HAI cửa sổ `alice` và `bob`**, cuộn xuống phần **Mã xác thực cuộc trò chuyện**.
  2. Chỉ rõ 12 nhóm 5 chữ số (60 chữ số) và mã QR trên cả hai màn hình **trùng khớp 100%**.
  - 📸 **Chụp `Hinh_06_So_khop_60_chu_so_QR.png`:** Hai cửa sổ đặt cạnh nhau hiện cùng 1 dãy 60 chữ số & QR giống nhau.

- **Bước 7 — Kiểm Chứng Offline Prekey Store (QUAN TRỌNG: Dùng Profile 2 cố định, KHÔNG dùng Ẩn danh):**
  1. **Đóng hẳn cửa sổ Profile 2 (`bob`)** (nhưng không xóa dữ liệu Profile).
  2. Trên cửa sổ `alice`, gõ gửi tin: `Tin nhan khi Bob dang ngoai tuyen`. Quan sát thấy hiện **1 dấu tích** (lưu trên Neon trạng thái `SENT`).
  3. Mở lại trình duyệt Profile 2 vào `https://ecc-rose.vercel.app` (nếu hết phiên cookie thì đăng nhập lại `bob` / `bob12345` — khóa trong `IndexedDB` của Profile 2 vẫn còn nguyên!): sau ~1–2 giây kết nối SSE, tin nhắn tự tải xuống giải mã rõ tiếng Việt và bên `alice` nhảy sang **2 dấu tích xanh (`DELIVERED`)**.
  - 📸 **Chụp `Hinh_07_Nhan_tin_Offline_1_tich_va_dong_bo_2_tich.png`:** Ghép 2 khung nhỏ (lúc `alice` hiện 1 dấu tích khi `bob` tắt web, và lúc `bob` mở lại giải mã xong hiện 2 dấu tích xanh).

- **Bước 8 — Đổi Đường Cong Sang `NIST P-256` & Xuất Bảng Số Liệu CSV / JSON:**
  1. Bấm nút Menu **`☰`** ở góc trên bên trái cửa sổ `alice` → bấm chuyển từ **`Curve25519`** sang **`NIST P-256`**.
  2. Đóng menu, gửi 3–4 tin nhắn nữa ở chế độ `NIST P-256` (so sánh thời gian `ms` với `Curve25519` trong Ngăn ổ khóa).
  3. Mở lại Menu **`☰`**, bấm **`Tải xuống CSV`** (mở xem nhanh bằng Excel hoặc Notepad để thấy các dòng `Curve25519` và `NIST P-256` kèm thời gian `ecdhMs`, `aeadMs`, `signatureMs`, `totalMs`).
  - 📸 **Chụp `Hinh_08_Menu_doi_duong_cong_va_file_CSV.png`:** Menu `☰` đang chọn `NIST P-256` + bảng file CSV mở lên cho thấy dữ liệu đo thật từ trình duyệt.

- **Bước 9 — Chạy Terminal Python Crypto Lab, Vitest & Grafana k6:**
  1. Mở Terminal font lớn tại `c:\Project\ecc-e2ee-chat`, chạy lần lượt 3 lệnh:
     ```powershell
     C:\Users\kn873\AppData\Local\Programs\Python\Python313\python.exe crypto-lab/ecc_fp_demo.py
     C:\Users\kn873\AppData\Local\Programs\Python\Python313\python.exe crypto-lab/ecdsa_nonce_reuse_poc.py
     C:\Users\kn873\AppData\Local\Programs\Python\Python313\python.exe -m unittest discover -s crypto-lab -p "test_*.py" -v
     ```
  - 📸 **Chụp `Hinh_09_Terminal_Crypto_Lab_va_Nonce_Reuse.png`:** Terminal hiện rõ chuỗi `2G=(6,3)`, `19G=None`, `[SEC-06 PART 1 E(F_17)] recovered k=6, d_A=5`, `[SEC-06 EXPLOIT] ... ms`, `[SEC-06 DEFENSE] verified`, và `Ran 2 tests ... OK`.
  2. Chạy thêm `npm test` (hiển thị `3 passed, 17 passed`) và mở/chụp phần tóm tắt k6 5.000 VUs (hoặc chạy nhanh lại `k6` nếu muốn quay live):
  - 📸 **Chụp `Hinh_10_Vitest_va_k6_5000_VUs.png`:** Kết quả `17/17` Vitest xanh + bảng kết quả Grafana k6 (`5000 max VUs`, `avg=4.75ms`, `socket_errors: 0`).

### 5.4. Bảng Ánh Xạ 10 Ảnh Chụp Vào Báo Cáo & Slide Thuyết Trình

| Mã ảnh | Chú thích chuẩn trong Báo cáo | Chèn vào Báo cáo (Người 2) | Chèn vào Slide (Người 1) |
| :--- | :--- | :--- | :--- |
| `Hinh_01` | Giao diện đăng ký/đăng nhập tối giản sinh đồng thời 2 bộ khóa ECC | Chương 4 — Mục 4.2 | Slide 10 |
| `Hinh_02` | Minh họa truyền tin E2EE thời gian thực giữa `alice` và `bob` trên Vercel | Chương 4 — Mục 4.2 & 4.3 (`SEC-01`) | Slide 10 (kèm Slide 11) |
| `Hinh_03` | Ngăn ổ khóa hiển thị thời gian đo `ms`, thẻ 4 mục DB và JSON gốc | Chương 4 — Mục 4.2 & 4.3 (`SEC-01`) | Slide 10 |
| `Hinh_04` | Dữ liệu thực tế trên bảng `messages` của Neon Postgres (0% bản rõ, `iv` độc lập) | Chương 4 — Mục 4.2 & 4.3 (`SEC-01`) | Slide 09 & Slide 10 |
| `Hinh_05` | Kết quả phòng thủ trước kiểm thử sửa 1-bit bản mã và giả mạo khóa | Chương 4 — Mục 4.3 (`SEC-02`, `SEC-03`) | Slide 08 |
| `Hinh_06` | Đối chiếu mã xác thực 60 chữ số và mã QR trùng khớp giữa hai đầu cuối | Chương 4 — Mục 4.3 (`SEC-03` TOFU) | Slide 10 |
| `Hinh_07` | Cơ chế hàng đợi ngoại tuyến (1 dấu tích `SENT` → tự đồng bộ SSE 2 dấu tích `DELIVERED`) | Chương 4 — Mục 4.2 | Slide 09 |
| `Hinh_08` | Chuyển đổi sang `NIST P-256` qua Menu và xuất bảng đo CSV từ trình duyệt | Chương 4 — Mục 4.3 (Benchmark trình duyệt) | Slide 13 |
| `Hinh_09` | Thực nghiệm toán học $\mathbb{F}_{17}$, bẻ khóa Nonce Reuse (`SEC-06`) & Interop (`INT-01..04`) | Chương 2 (§2.2), Chương 3 (§3.3), Chương 4 (§4.3) | Slide 04 & Slide 12 |
| `Hinh_10` | Kết quả kiểm thử tự động Vitest (`17/17`) và chịu tải Grafana k6 (`5.000 VUs`) | Chương 4 — Mục 4.3 (`k6` 3 điểm quan sát) | Slide 12 & Slide 13 |

### 5.5. Kịch Bản Quay Video Dự Phòng 2p45 (5 Cảnh Liên Tục — Lưu Phòng Sự Cố Mạng)

Quay 1 mạch `1920×1080` bằng OBS Studio (tắt thông báo Windows trước khi quay!), tuân theo 5 mốc thời gian sau:

| Mốc thời gian | Cảnh quay | Thao tác trên màn hình | Câu thuyết minh ngắn (1–2 câu) |
| :---: | :--- | :--- | :--- |
| **0:00 – 0:40** | **Cảnh 1: Chat 2 cửa sổ & Zero-Knowledge** | Hiện `alice` & `bob` trên `https://ecc-rose.vercel.app`. `alice` gửi 2 tin `Mat khau giao dich 123456` → hiện 2 dấu tích xanh bên `alice`, nội dung hiện tức thì bên `bob`. | *"Đây là bản web chạy trực tiếp trên Vercel. Khi Alice gửi cùng một mật khẩu 2 lần, cả hai đều giải mã tức thì ở đầu nhận thông qua SSE."* |
| **0:40 – 1:20** | **Cảnh 2: Ngăn ổ khóa & Neon Postgres** | Bấm ổ khóa → chỉ 3 thẻ `ms` + thẻ 4 mục DB + `Xem dữ liệu gốc` → chuyển tab Neon Console `messages`, phóng to 2 dòng vừa gửi có `iv`/`ciphertext`/`sig` khác nhau hoàn toàn. | *"Trên Neon Postgres hoàn toàn không có chữ rõ, kể cả 2 tin giống hệt nhau vẫn sinh IV và bản mã khác hoàn toàn nhờ Ephemeral Key mới mỗi tin."* |
| **1:20 – 1:50** | **Cảnh 3: Tấn công giả lập & Đổi đường cong** | Quay lại web: bấm `Thử sửa bản mã` & `Thử giả mạo khóa` (hiện chặn tức thì) → mở `☰` đổi sang `NIST P-256`, gửi 1 tin và bấm `Tải CSV`. | *"Hai nút kiểm tra cô lập phía trình duyệt chứng minh gói tin bị đảo 1 bit hoặc tráo khóa sẽ bị chặn ngay trước khi giải mã; người dùng có thể đổi tức thì sang NIST P-256 và xuất CSV số liệu."* |
| **1:50 – 2:20** | **Cảnh 4: Offline Prekey Store** | Tắt cửa sổ Profile 2 (`bob`) → `alice` gửi tin Offline (hiện 1 tích) → mở lại Profile 2 (`bob`) → tin tự giải mã và `alice` nhảy lên 2 tích xanh. | *"Khi Bob ngoại tuyến, máy chủ lưu tạm bản mã; lúc Bob quay lại, hệ thống tự đồng bộ, xác minh chữ ký và giải mã bằng Prekey."* |
| **2:20 – 2:50** | **Cảnh 5: Terminal Crypto Lab & Tests** | Chuyển sang Terminal: chạy `ecdsa_nonce_reuse_poc.py` (hiện `recovered d_A=5` và `0.0367 ms` trên P-256) và `npm test` (`17/17 passed`). | *"Cuối cùng, phòng lab Python chứng minh mức độ nguy hiểm khi lặp nonce ECDSA — khôi phục khóa riêng chỉ trong vài chục micro-giây — và bộ 17 bài kiểm thử tự động xác nhận toàn bộ hệ thống phòng thủ đạt chuẩn."* |

---

## Phần 6 — Bộ Câu Hỏi Vấn Đáp Sát Code Thật & Bảng "Nên Nói / Tránh Nói"

### 10 Câu Hỏi Trọng Tâm Khớp 100% Web Đang Chạy
1. **Tại sao dùng Next.js + Neon Postgres + SSE trên Vercel thay vì SQLite + WebSocket như đề cương đầu?**
   → *Trả lời:* Vercel chạy hàm serverless (hệ thống tệp chỉ đọc/tạm thời) nên file SQLite cục bộ sẽ mất dữ liệu; **Neon Postgres** giải quyết bền vững ACID (kể cả `FOR UPDATE SKIP LOCKED` cho OPK và bảng `rate_limits`) với 100% SQL tham số hóa; **SSE (`/api/v1/messages/stream`)** kết hợp tự nối lại qua `Last-Event-ID` hoạt động ổn định qua HTTPS mà không cần dựng thêm máy chủ WebSocket riêng. Trong khi đó, một node WebSocket nhẹ (`src/bench/ws-relay-server.ts`) vẫn được tách riêng để chạy thực nghiệm k6 5.000 kết nối.
2. **Khóa riêng Curve25519 lưu thế nào trong IndexedDB khi Web Crypto trước đây chưa hỗ trợ native X25519 ở mọi nơi?**
   → *Trả lời:* Nhóm kết hợp ưu điểm hai tầng: toàn bộ khóa **NIST P-256** lưu dạng `CryptoKey (extractable: false)` bằng Web Crypto native; còn toàn bộ khóa bí mật **Curve25519** (`@noble/curves`) được bọc mã hóa bằng **Master Wrapping Key (`AES-256-GCM extractable: false`)** gắn `AAD` theo `userId` (`keystore.ts` + `keystore-wrap.ts`) trước khi lưu vào `IndexedDB v2`, đảm bảo kể cả XSS đọc JSON trong `IndexedDB` cũng không lấy được khóa gốc dạng rõ.
3. **Tại sao kết quả đo Python `cryptography` cho thấy NIST P-256 KeyGen (`0.0158 ms`) / Sign (`0.0241 ms`) ngang ngửa thậm chí nhỉnh hơn Ed25519 (`0.0338 ms` / `0.0334 ms`)?**
   → *Trả lời:* Vì OpenSSL / Python `cryptography` trên x86-64 sử dụng tập lệnh tối ưu hợp ngữ chuyên biệt **`ecp_nistz256`** (AVX2/ADX) cho NIST P-256, trong khi Curve25519 vẫn chiến thắng ở **phép thỏa thuận khóa ECDH (`0.0329 ms` vs `0.0440 ms`)**, **kích thước khóa công khai gọn nhất (`32 B` vs `65 B` raw)** và **tính hằng thời gian tự nhiên không cần rẽ nhánh bảng tra lớn**. Nhóm tách rành mạch bảng đo Native với bảng đo trình duyệt để đối chiếu công bằng.
4. **Không có `XChaCha20-Poly1305` (192-bit nonce) mà dùng `ChaCha20-Poly1305` (96-bit nonce) có sợ trùng nonce không?**
   → *Trả lời:* Không. Giới hạn 96-bit nonce theo NIST SP 800-38D áp dụng khi nhiều tin nhắn dùng chung **1 khóa** `K_enc`. Trong giao thức của đồ án (`protocol.ts`), **mỗi tin nhắn** sinh một `EK_A` mới và qua `HKDF-SHA256` kèm `msgId` để tạo khóa `K_enc` hoàn toàn độc lập, nên không bao giờ xảy ra kịch bản 2 tin nhắn dùng chung cặp `(K_enc, nonce)`.
5. **Hai nút "Thử sửa bản mã" và "Thử giả mạo khóa" trong Ngăn ổ khóa hoạt động ra sao? Có làm hỏng dữ liệu Server không?**
   → *Trả lời:* Hoàn toàn không. Cả 2 nút chạy cô lập **100% trong bộ nhớ trình duyệt (`safety-number.ts`)**: tạo một bản sao gói tin, đảo 1 bit hoặc tráo khóa tạm thời giả rồi chạy qua hàm xác minh chữ ký thật của hệ thống. Nhóm tuyệt đối **không** mở cửa hậu `demoTamperMode` trên Server deploy công khai.
6. **Tại sao k6 Smoke Test lên Vercel (`https://ecc-rose.vercel.app`) cho `p(95) = 1.73s` trong khi k6 Local 5.000 VUs chỉ có `avg = 4.76 ms`?**
   → *Trả lời:* Vì hai bài test đo hai thứ hoàn toàn khác nhau: Local 5.000 VUs đo năng lực relay WebSocket + validate Zod trên LAN loopback (`4.76 ms`), còn Smoke Test lên Vercel là gọi từ Việt Nam qua Internet sang vùng máy chủ `iad1` (Washington D.C.) kích hoạt Serverless cold-start và `SELECT 1` trên Neon Postgres (`med = 498 ms`, `0.00%` lỗi).
7. **Tại sao trong k6 Profile A (5.000 VUs) phải giữ kết nối bền (`VU_HOLD_MS`) và dùng `SharedArray` gói tin dựng sẵn?**
   → *Trả lời:* Hai lý do thực nghiệm: (1) Nếu mỗi iteration đóng/mở TCP socket liên tục qua mốc ~16.384 kết nối trong 120s, hệ điều hành Windows sẽ cạn cổng tạm `TIME_WAIT`; (2) Nếu bắt 5.000 VU tự chạy sinh khóa/ký ECC trong Goja VM, máy sinh tải k6 sẽ nghẽn trước Server (~10 MB/VU). Dùng `SharedArray` 200 gói E2EE 15 trường hợp lệ giúp đo chính xác năng lực Server (`peak 5.002` socket, `heap 42.2 MB`, `0` lỗi).
8. **Nếu Bob đăng nhập ở một thiết bị mới tinh chưa có `IndexedDB` cũ thì chuyện gì xảy ra?**
   → *Trả lời:* Do Server Zero-Knowledge không giữ Private Key nên thiết bị mới không thể giải mã lịch sử cũ. Hệ thống hiện hộp thoại ***"Thiết bị mới chưa có khóa bí mật"*** với 1 nút duy nhất **`Tạo khóa mới cho máy này`** gọi `POST /api/v1/keys/reset` (tăng `key_version`), đồng thời phía Alice lập tức hiện thanh cảnh báo đổi mã xác thực để chống đánh tráo danh tính.
9. **MVP hiện tại đạt Forward Secrecy ở mức nào và hạn chế lớn nhất là gì?**
   → *Trả lời:* Nhờ sinh `EK_A` mới mỗi tin nhắn kết hợp tiêu thụ `One-Time Prekey` (`deleteConsumedOpkLocal`), mỗi tin nhắn dùng OPK đều có khóa `K_enc` độc lập (Forward Secrecy). Hạn chế trung thực của MVP: chưa có **Double Ratchet** (nên chưa tự chữa lành nếu lộ khóa dài hạn — Post-Compromise Security), chưa phòng thủ tự động nếu Server độc hại tráo danh tính **ngay lần đầu đăng ký** (TOFU — giảm thiểu bằng Safety Number 60 chữ số), và chưa có Strict Nonce-based CSP ở `next.config.ts`.
10. **Tại sao lại xóa hết ngoặc đơn `()` và thuật ngữ sâu khỏi giao diện chat chính?**
    → *Trả lời:* Màn hình chính phục vụ trải nghiệm người dùng bình thường như Telegram; mọi thông số chuyên sâu (`ECDH`, `ECDSA`, `AES-256`, `NIST P-256`, `Curve25519`) được thu gọn vào **Ngăn ổ khóa ẩn** và được kiểm soát tự động bằng bài test `tests/ui-vocabulary.test.ts` để đảm bảo giao diện thuyết trình sạch, dễ nhìn và nhất quán với những gì nhóm nắm chắc.

### Bảng "Nên Nói / Tuyệt Đối Tránh Nói" Trước Hội Đồng

| Tuyệt đối TRÁNH nói | Cách nói chuẩn xác kỹ thuật |
| :--- | :--- |
| *"Hệ thống em an toàn tuyệt đối, không thể hack."* | *"Hệ thống bảo vệ nội dung trước máy chủ không tin cậy và các lớp tấn công ECC đã kiểm chứng (`17/17` Vitest); điểm tin cậy còn lại là thiết bị đầu cuối và đối chiếu Safety Number lần đầu (TOFU)."* |
| *"Web tụi em vẫn chạy Fastify + SQLite ở localhost..."* | *"Bản triển khai thực tế dùng **Next.js 15 trên Vercel Fluid Compute + Neon Postgres (5 bảng) + SSE** để chạy ổn định online cho cả giảng viên tự kiểm chứng."* |
| *"Curve25519 lúc nào cũng nhanh hơn P-256 gấp 4 lần."* | *"Curve25519 gọn hơn (`32 B`) và hằng thời gian tự nhiên, nhanh hơn ở `ECDH`; khi chạy native OpenSSL có `ecp_nistz256`, P-256 rất cạnh tranh ở `KeyGen`/`Sign` — cả hai đều vượt xa `RSA-3072` hàng chục tới hàng nghìn lần."* |
| *"Web Crypto API tự chạy RFC 6979 và hỗ trợ XChaCha20."* | *"P-256 dùng Web Crypto (`extractable: false`, CSPRNG của OS); Curve25519 dùng `@noble/curves` với `ChaCha20-Poly1305` (bọc bởi Master Wrapping Key AES-256-GCM trong `IndexedDB v2`); RFC 6979 kiểm chứng độc lập trong `crypto-lab/`."* |
