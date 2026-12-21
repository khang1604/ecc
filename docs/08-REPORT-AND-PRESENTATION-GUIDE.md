# 08 — Cẩm Nang Viết Báo Cáo, Thuyết Trình & Quay Chụp Demo (Nhóm 3 Người)

> Cẩm nang chính thức dành cho **nhóm 3 thành viên** bảo vệ đồ án *"Ứng dụng Mật mã Đường cong Elliptic (ECC) trong Truyền tin Mã hóa Đầu cuối (E2EE) và Chữ ký số"*, gắn trực tiếp với hệ thống đang chạy thật tại **`https://ecc-rose.vercel.app`** và mã nguồn **`https://github.com/khang1604/ecc`**.

---

## Phần 1 — Phân Vai Nhóm 3 Thành Viên & 6 Kiến Thức Cốt Lõi Chung

Để cả 3 thành viên tự tin trình bày và trả lời chéo trước hội đồng dù giảng viên chỉ định bất kỳ ai:

| Thành viên | Nhiệm vụ chính | Chặng Slide & Demo khi bảo vệ | Phần nắm bắt chéo bắt buộc |
| :--- | :--- | :--- | :--- |
| **Người 1** | **Thuyết trình, Slide & Quay chụp Demo** | **Slide 10–11 & 14:** Ảnh giao diện + **LIVE DEMO Web `https://ecc-rose.vercel.app` + Neon Console** (`alice` / `bob`) & Kết luận. | Đọc giải thích 4 mục trên thẻ bản mã DB, cơ chế vì sao server không giải mã được, và ý nghĩa Safety Number 60 chữ số. |
| **Người 2** | **Viết Báo cáo 4 Chương & Toán học** | **Slide 01–05:** Mở đầu, Bài toán `RSA vs ECC`, Phạm vi MVP vs Phase 2, Toán học $\mathbb{F}_{17}$ & so sánh `Curve25519` vs `NIST P-256`. | Nắm luồng Prekey + SSE và đọc được bảng kết quả `SEC-01..07`, `benchmark-results.json`, `k6-results.json`. |
| **Người 3** | **Code, Kiểm thử, Crypto Lab & k6** | **Slide 06–09 & 12–13:** Giao thức E2EE, Keystore `IndexedDB v2`, Ma trận phòng thủ, Kiến trúc Vercel/Neon, **LIVE DEMO Terminal Python** & Số liệu Benchmark/k6. | Giải thích bằng ngôn ngữ dễ hiểu lý do dùng song song `Curve25519` + `NIST P-256` và tác dụng của Master Wrapping Key. |

### 6 Điều Cả 3 Thành Viên Bắt Buộc Nắm Chắc
1. **Zero-Knowledge nghĩa là gì?** Máy chủ Vercel và Neon Postgres chỉ thấy tên đăng nhập, khóa công khai và bản mã JSONB; toàn bộ khóa bí mật nằm tại `IndexedDB v2` ở trình duyệt.
2. **Vì sao dùng song song cả `Curve25519` và `NIST P-256`?** `Curve25519` khóa gọn `32 bytes`, chạy hằng thời gian tự nhiên; `NIST P-256` phổ biến toàn cầu, có tăng tốc phần cứng (`ecp_nistz256`) trên Web Crypto/OpenSSL — dùng song song để đối chiếu công bằng.
3. **Cách bảo vệ Private Key trên trình duyệt?** `NIST P-256` dùng `CryptoKey (extractable: false)`; toàn bộ khóa riêng `Curve25519` được bọc mã hóa bởi **Master Wrapping Key (`AES-256-GCM extractable: false`, `AAD = ECC-KEYSTORE-WRAP-v1:<userId>`)** trước khi lưu xuống `IndexedDB v2`.
4. **Quy trình gửi & nhận 1 tin nhắn E2EE?** Kiểm tra chữ ký `SPK` → kiểm tra điểm (`PKV`/`X25519`) → sinh `EK_A` mới → `ECDH` + `HKDF-SHA256` tạo khóa `K_enc` riêng cho từng tin → `AEAD` (`ChaCha20-Poly1305` hoặc `AES-256-GCM`) kèm `AAD` tiền tố độ dài 4-byte → ký số (**Verify-before-Decrypt** ở đầu nhận).
5. **Nếu lặp số ngẫu nhiên $k$ khi ký `ECDSA` thì hậu quả gì?** Chỉ cần 2 chữ ký chung $r$ là tính ngược ra $k$ và khóa riêng $d_A$ ngay tức thì (`crypto-lab/ecdsa_nonce_reuse_poc.py` phục hồi trên P-256 trong **`0.0367 ms`**). Hệ thống phòng thủ bằng Ed25519 tất định (RFC 8032) và Web Crypto CSPRNG / RFC 6979.
6. **Vì sao tách riêng Benchmark Python, CSV trình duyệt và k6 5.000 VUs?** Micro-benchmark Python đo thuật toán cùng tầng native; file CSV từ Menu web đo chi phí thực trên trình duyệt; Grafana `k6` dùng 200 gói dựng sẵn (`SharedArray`) để đo đúng năng lực định tuyến JSON + Zod của Server (`peak 5.002` socket, `avg RTT = 4.76 ms`, `0` lỗi).

---

## Phần 2 — Hướng Dẫn Viết Báo Cáo 4 Chương Chi Tiết (Dành Cho Người 2)

### 2.1. Cấu trúc tổng thể (~55–70 trang) & Quy tắc viết từng mục

- **Phần Mở đầu (4–5 trang):**
  - *Cần viết:* 4 trụ cột ATTT (Confidentiality, Integrity, Authentication, Non-repudiation), bài toán $O(n^2)$ khóa đối xứng và gánh nặng RSA 3072-bit. Bảng 2 cột khóa chặt **Phạm vi MVP Phase 1** (Chat E2EE 1-1 Online/Offline trên Vercel + Neon + SSE, song song `Curve25519` & `NIST P-256`, Phòng lab Python, Vitest `17/17`, OpenSSL Interop `2/2`, k6 `5.000 VUs`) vs **Hướng mở rộng Phase 2** (Double Ratchet, Chat nhóm MLS `RFC 9420`, Hybrid PQC `ML-KEM / X-Wing`).
- **Chương 1 — Tổng quan & Cơ sở lựa chọn ECC + AEAD (`§1.1–§1.3`, 10–12 trang):**
  - *§1.1:* IFP/GNFS (hạ-mũ) vs ECDLP/Pollard's $\rho$ ($O(\sqrt{n})$ hàm mũ) (`[1]`, `[2]`, `[5]`, `[16]`).
  - *§1.2:* Bảng đối chiếu chuẩn **RSA-3072** (`422 B` SPKI, ký `1.5787 ms`, tạo khóa `161.1246 ms`) vs **NIST P-256** (**`33 B` nén SEC1 / `65 B` raw / `91 B` SPKI**, chữ ký `64 B` P1363 / `71 B` DER) vs **Curve25519 / Ed25519** (`32 B` public key, `64 B` chữ ký).
  - *§1.3:* Cơ sở chọn `AES-256-GCM` & `ChaCha20-Poly1305` (hằng thời gian ARX), phân biệt ngưỡng `2³²` (`NIST SP 800-38D §8.3`) với ngưỡng sinh nhật `2⁴⁸`.
  - *Vào web lấy ví dụ thật:* Mở `https://ecc-rose.vercel.app`, gửi **2 tin giống hệt nhau** `"Mat khau giao dich 123456"` từ `alice` sang `bob`, kiểm tra 2 giá trị `iv` & `ciphertext` khác nhau hoàn toàn trong Ngăn ổ khóa hoặc bảng `messages` trên Neon.
- **Chương 2 — Nền tảng Toán học ECC & Hai Đường cong (`§2.1–§2.3`, 12–15 trang):**
  - *§2.1:* Trường $\mathbb{F}_p$, phương trình Weierstrass $y^2 \equiv x^3 + ax + b \pmod p$, điều kiện trơn $\Delta \not\equiv 0$, luật cộng Affine và 3 biên (`P + O = P`, `P + (-P) = O`, `y₁ = 0 ⇒ 2P = O`).
  - *§2.2:* **Ví dụ tính tay trên $E(\mathbb{F}_{17}): y^2 \equiv x^3 + 2x + 2 \pmod{17}$** ($G = (5,1), n = 19$): $2G = (6,3)$, $3G = (10,6)$, $19G = \mathcal{O}$, $d_A = 5 \Rightarrow Q_A = (9,16)$, $d_B = 7 \Rightarrow Q_B = (0,6)$, và bí mật chung $S = 5 Q_B = 7 Q_A = (10,11)$.
  - *Kiểm chứng trên Terminal:* Chạy `python crypto-lab/ecc_fp_demo.py` chụp kết quả từng bước bit Double-and-Add (`Hinh_09`).
  - *§2.3:* Tối ưu tọa độ Jacobian (`a = -3`, `4M + 4S`, `ecp_nistz256`, truy vết seed `lrand48()` của P-256) vs Montgomery Ladder tọa độ `XZ` & Complete Addition Law (`Curve25519`/`Ed25519`), 3 phép kẹp bit Key Clamping (`k[0] &= 248`, `k[31] &= 127`, `k[31] |= 64`) và Twist Security.
- **Chương 3 — Giao thức Mật mã & 6 Lỗ hổng Thực tế (`§3.1–§3.3`, 12–15 trang):**
  - *§3.1:* Tách biệt khóa (`IK_sign`, `IK_dh`, `SPK`, 25 `OPK`/suite nạp bù 20 khi `< 5`, `EK`), Dual/Triple DH → `HKDF-SHA256` → `AEAD + AAD` (tiền tố độ dài 4-byte) → **Encrypt-then-Sign** & **Verify-before-Decrypt**. *Vào web lấy ví dụ thật:* bấm **`Ngăn ổ khóa → Xem dữ liệu gốc`** để copy trọn vẹn chuỗi JSON 15 trường thật (`schemas.ts`) đưa vào Báo cáo!
  - *§3.2:* ECDSA (kiểm tra $P \neq \mathcal{O}$, Low-S, DER ↔ P1363) & Ed25519 (RFC 8032, `{ zip215: false }`).
  - *§3.3:* Phân tích 6 lỗ hổng thực chiến: MITM & Surreptitious Forwarding, Invalid Curve Attack (PKV), Small-Subgroup (RFC 7748), **Nonce Reuse** (kèm ví dụ số trên $\mathbb{F}_{17}$: $d_A=5, k=6, r=16, z_1=10 \Rightarrow s_1=15, z_2=4 \Rightarrow s_2=14 \Rightarrow k=6, d_A=5$ và thực nghiệm `0.0367 ms` trên P-256), PuTTY `CVE-2024-31497` HNP (58–60 chữ ký), và EdDSA Double Public Key Oracle (`arXiv:2308.15009`). *Vào web test thật:* bấm `Thử sửa bản mã` & `Thử giả mạo khóa` chụp ảnh `Hinh_05`.
- **Chương 4 — Thiết kế Hệ thống, Thực nghiệm & Hướng Mở rộng (`§4.1–§4.4`, 15–18 trang):**
  - *§4.1:* Chèn sơ đồ Kiến trúc & Tuần tự Next.js 15 + Neon Postgres + SSE từ `docs/03-SYSTEM-ARCHITECTURE.md`:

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

  - *§4.2:* Lược đồ **5 bảng Neon Postgres** (`users`, `signed_prekeys`, `one_time_prekeys`, `messages`, `rate_limits`), 13 API JSend, cấu trúc JSON 15 trường và `IndexedDB v2` (vào web bấm `F12 → Application → IndexedDB` kiểm tra trực tiếp `wrapping_keys` và `wrappedCurve25519`).
  - *§4.3:* Toàn bộ kết quả thực đo duy nhất từ `docs/05-TEST-AND-BENCHMARK.md`, `docs/benchmark-results.json` và `docs/k6-results.json`, cộng bảng **Benchmark Trình duyệt** tự lấy bằng cách nhắn 5 tin `Curve25519` + 5 tin `NIST P-256` trên web rồi bấm **`Tải CSV`** trong Menu `☰`.
  - *§4.4:* Hướng phát triển Phase 2: Double Ratchet, MLS RFC 9420 (`TreeKEM` $O(\log_2 N)$), Hybrid PQC (`X-Wing = X25519 + ML-KEM-768`), và Strict Nonce-based CSP.

### 2.2. Ánh xạ 40 Tài liệu Tham khảo (`docs/07-REFERENCES.md`)
- **Chương 1:** `[1]`, `[2]`, `[5]`, `[10]`, `[16]`
- **Chương 2:** `[12]`, `[13]`, `[14]`, `[15]`, `[33]`, `[35]`, `[38]`, `[39]` *(mở rộng: `[17–21]`, `[36]`)*
- **Chương 3:** `[3]`, `[4]`, `[23]`, `[24]`, `[25]`, `[26]`, `[27]`, `[34]` *(mở rộng: `[11]`, `[22]`, `[28–30]`)*
- **Chương 4 (Thực nghiệm & k6):** `[37]`, `[40]`
- **Chương 4 (Phase 2 MLS & Hybrid PQC):** `[6]`, `[7]`, `[8]`, `[9]`, `[31]`, `[32]`

---

## Phần 3 — Thiết Kế 14 Slide Chính + 3 Slide Phụ Lục Cho Nhóm 3 Người

| Slide | Người nói | Chủ đề & Nội dung hiển thị (25–35 từ) | Hình / Ví dụ cần ghép | Thời lượng |
| :---: | :---: | :--- | :--- | :---: |
| **01** | Người 2 | **Trang bìa:** Tên đề tài, 3 thành viên, GVHD. Hook: *"Khóa 32 byte, ký nhanh hơn RSA hàng chục lần — Web Chat E2EE Zero-Knowledge chạy thật trên Vercel."* | Icon ECC giữa 2 trình duyệt có ổ khóa | 30s |
| **02** | Người 2 | **Bài toán & Động lực:** 4 trụ cột ATTT. Bất cập $O(n^2)$ khóa đối xứng và RSA-3072 (`422 B` SPKI, KeyGen `161 ms`) vs ECC (`32–65 B`, `< 0.04 ms`). | Biểu đồ cột so kích thước & thời gian KeyGen | 1p |
| **03** | Người 2 | **Phạm vi MVP vs Phase 2:** Đã làm (Chat 1-1 Online/Offline, song song `Curve25519` & `NIST P-256`, Lab Python, 17 Vitest, k6 5.000 VUs) vs Phase 2 (Double Ratchet, MLS, Hybrid PQC). | Bảng 2 cột đối xứng xanh/xám | 1p |
| **04** | Người 2 | **Toán học ECC trên $\mathbb{F}_p$:** $y^2 \equiv x^3 + ax + b \pmod p$, bài toán ECDLP ($O(\sqrt{n})$), ví dụ $\mathbb{F}_{17}$: $d_A=5, d_B=7 \Rightarrow S=(10,11)$. | Hình cộng điểm + ảnh `Hinh_09` góc $\mathbb{F}_{17}$ | 1p |
| **05** | Người 2 | **So sánh `Curve25519` vs `NIST P-256`:** Bảng 4 dòng gọn (`32 B` vs `33 B` nén/`65 B` raw; Montgomery hằng thời gian vs Weierstrass cần kiểm tra điểm). | Bảng 2 cột tô nổi khác biệt | 1p |
| **06** | Người 3 | **Giao thức E2EE 1 tin nhắn:** `ECDH` (`SPK` + `OPK` + `EK`) → `HKDF-SHA256` → `AES-256` / `ChaCha20` (kèm `AAD`) → `ECDSA` / `Ed25519` (**Verify-before-Decrypt**). | Sơ đồ 4 hộp + JSON thật từ `Xem dữ liệu gốc` | 1p |
| **07** | Người 3 | **An toàn khóa & Chữ ký số:** Tách khóa ký và ECDH; `IndexedDB v2`: P-256 `extractable: false`, Curve25519 bọc bằng **Master Wrapping Key `AES-256`**; chữ ký xác định tránh lặp $k$. | Ảnh chụp DevTools `IndexedDB wrapping_keys` | 1p |
| **08** | Người 3 | **Ma trận Phòng thủ Tấn công:** 5 dòng gọn (Nghe lén Server, Đảo 1 bit, MITM Prekey, Điểm đường cong lỗi, Lặp Nonce `k`). | Chèn `Hinh_05` (2 nút thử cô lập trên web) | 1p |
| **09** | Người 3 | **Kiến trúc Vercel + Neon Postgres + SSE:** Next.js 15 Fluid Compute + 5 bảng Neon (`messages` lưu JSONB) + SSE đồng bộ tin tức thì & Offline Prekey Store. | Sơ đồ luồng + góc `Hinh_04` & `Hinh_07` | 1p |
| **10** | Người 1 | **Giao diện Web Tối Giản & Menu ☰:** Màn hình chat tiếng Việt tự nhiên + Ngăn Ổ Khóa (`ms`, thẻ 3 mục dữ liệu máy chủ + `Xem dữ liệu gốc`) + Menu `☰` chuyển đổi **Đã mã hóa đầu cuối ↔ Chưa mã hóa** để đối chứng. | Ảnh 2 cửa sổ web thật | 1p |
| **11** | **Người 1** | **LIVE DEMO 2 KỊCH BẢN (Neon Console + Tài khoản thứ 3 `eve`):** `alice` ↔ `bob` + **Neon Console** (giả lập Hacker chiếm CSDL) + `eve` (`F12` thử vượt quyền BOLA `403`). So sánh **Chưa mã hóa** (lộ nguyên văn & SQL sửa trót lọt) vs **Đã mã hóa ECC** (`0%` chữ rõ & đảo 1 bit bản mã bị `bob` bật cảnh báo đỏ chặn ngay). | 2 cửa sổ chat + Neon Console + `eve` | 3p |
| **12** | **Người 3** | **LIVE DEMO 3 (Terminal Python & Test):** Chạy `ecc_fp_demo.py`, `ecdsa_nonce_reuse_poc.py` (phục hồi $d_A$ trong `0.0367 ms`), + tổng kết `18/18` Vitest & `2/2` Interop. | Terminal font 18–20pt + `Hinh_09` dự phòng | 1p30s |
| **13** | Người 3 | **Benchmark & Chịu tải Grafana `k6`:** Micro-benchmark Python (`ECC vs RSA-3072`), bảng CSV trình duyệt, k6 5.000 VUs (**5.002** socket, **1,35 triệu** gói tin, **avg 4.76 ms**, **0** lỗi) + Smoke Vercel. | Biểu đồ + bảng `k6` + `Hinh_08`, `Hinh_10` | 1p |
| **14** | Người 1 | **Kết luận & Hướng phát triển:** 3 đóng góp chính; nhìn thẳng giới hạn MVP (TOFU, chưa có PCS/CSP nonce); hướng mở rộng PQC; mời hội đồng Q&A. | QR code dẫn thẳng tới `https://ecc-rose.vercel.app` | 1p |

**3 Slide Phụ Lục Dự Phòng (đặt sau Slide 14):**
- **Slide A1:** Tối ưu tọa độ (`Jacobian a=-3` `4M+4S` vs `Montgomery Ladder XZ`) + nguồn gốc seed `lrand48()` của NIST P-256 + Key Clamping 3 phép kẹp bit.
- **Slide A2:** Lỗ hổng chữ ký nâng cao (PuTTY `CVE-2024-31497` HNP 58–60 chữ ký & EdDSA Double Public Key Oracle `arXiv:2308.15009`).
- **Slide A3:** Giao thức nhóm **MLS RFC 9420 (`TreeKEM` $O(\log_2 N)$)** & **Hybrid PQC (`X-Wing = X25519 + ML-KEM-768`)** (+2.27 KB/handshake).

---

## Phần 4 — Cẩm Nang Thực Hành, Quay & Chụp Demo A → Z (`alice` / `bob`)

### 4.1. Cảnh báo quan trọng về Trình duyệt
> [!IMPORTANT]
> **KHÔNG dùng cửa sổ Ẩn danh (Incognito) cho tài khoản `bob` khi quay/test kịch bản Offline!** Cửa sổ Ẩn danh xóa sạch `IndexedDB` ngay khi đóng, khiến lúc mở lại `bob` sẽ kích hoạt luồng *"Thiết bị mới chưa có khóa bí mật"* (`POST /api/v1/keys/reset`) thay vì giải mã tin cũ bằng khóa trước đó.
> **Giải pháp chuẩn:** Mở **2 Browser Profile cố định riêng biệt** (ví dụ Chrome/Brave **Profile 1 cho `alice`** bên trái và **Profile 2 cho `bob`** bên phải; hoặc Chrome + Edge). Chỉ dùng Ẩn danh nếu cố tình minh họa kịch bản đăng nhập ở máy lạ chưa có khóa.

### 4.2. Quy trình 9 bước thực hành lấy dữ liệu thật & chụp đủ 10 ảnh (`Hinh_01` → `Hinh_10`)
1. **Bước 1 (`Hinh_01`):** Mở `https://ecc-rose.vercel.app` ở 2 cửa sổ Profile riêng → đăng ký `alice` (`alice12345`) và `bob` (`bob12345`).
2. **Bước 2 (`Hinh_02`):** Bên `alice`, tìm `bob`, gửi **2 tin giống hệt nhau** `"Mat khau giao dich 123456"` và 1 tin tiếng Việt `"Bao cao doanh thu quy 4 dat 2,5 ty dong"` → `bob` nhắn lại `"Da nhan du lieu an toan!"` (thấy rõ 2 dấu tích xanh).
3. **Bước 3 (`Hinh_03`):** Bấm biểu tượng **ổ khóa xanh** bên `alice` xem 3 thẻ `ms`, thẻ 4 mục DB và bấm **`Xem dữ liệu gốc`** lấy JSON 15 trường thật.
4. **Bước 4 (`Hinh_04`):** Mở `https://console.neon.tech` → bảng **`messages`**, khoanh đỏ 2 dòng của `"Mat khau giao dich 123456"` có `iv`, `ciphertext`, `sig` khác nhau hoàn toàn và `0%` chữ rõ (kèm chụp bảng `users` & `one_time_prekeys`).
5. **Bước 5 (`Hinh_05`):** Quay lại Ngăn ổ khóa của `alice` → bấm **`Thử sửa bản mã`** và **`Thử giả mạo khóa`** để chụp kết quả chặn ngay lập tức.
6. **Bước 6 (`Hinh_06`):** Mở Ngăn ổ khóa ở **cả hai cửa sổ `alice` & `bob`**, chụp đối chiếu dãy 60 chữ số và mã QR giống hệt nhau.
7. **Bước 7 (`Hinh_07`):** **Đóng cửa sổ Profile 2 (`bob`)** → `alice` gửi `"Tin nhan khi Bob dang ngoai tuyen"` (hiện **1 dấu tích**) → mở lại Profile 2 vào `https://ecc-rose.vercel.app` (`bob` tự nhận qua SSE giải mã rõ tiếng Việt và `alice` chuyển **2 dấu tích xanh**).
8. **Bước 8 (`Hinh_08`):** Bấm Menu **`☰`** bên `alice`, chuyển sang **`NIST P-256`**, gửi thêm 5 tin nhắn rồi bấm **`Tải CSV`** mở Excel để tính thời gian trung bình thực tế trên trình duyệt. *(Có thể bấm thêm `F12 → Application → IndexedDB` chụp `wrapping_keys` và `wrappedCurve25519` cho Slide 07).*
9. **Bước 9 (`Hinh_09`, `Hinh_10`):** Trên PowerShell font 18–20pt tại `c:\Project\ecc-e2ee-chat`, chạy `ecc_fp_demo.py`, `ecdsa_nonce_reuse_poc.py`, `unittest` (`2/2 OK`) để chụp `Hinh_09`; chạy `npm test` (`17/17 PASS`) & tổng kết Grafana `k6` (`5.002` socket, `avg 4.76 ms`, `0` lỗi) để chụp `Hinh_10`.

### 4.3. Kịch bản Quay Video Dự Phòng 2p50 (5 Cảnh Liên Tục — OBS Studio)
- **0:00–0:40 (Cảnh 1):** Chat 2 cửa sổ `alice` ↔ `bob` gửi 2 tin `"Mat khau giao dich 123456"` → hiện 2 dấu tích xanh.
- **0:40–1:20 (Cảnh 2):** Mở Ngăn ổ khóa (`ms`, `Xem dữ liệu gốc`) → chuyển sang Neon Console bảng `messages` chỉ rõ 2 bản mã khác nhau, 0% chữ rõ.
- **1:20–1:50 (Cảnh 3):** Bấm `Thử sửa bản mã` & `Thử giả mạo khóa` → mở `☰` đổi `NIST P-256`, gửi 1 tin rồi bấm `Tải CSV`.
- **1:50–2:20 (Cảnh 4):** Đóng cửa sổ Profile 2 (`bob`) → `alice` gửi tin (`1` tích) → mở lại Profile 2 (`bob`) tự giải mã & chuyển `2` dấu tích xanh.
- **2:20–2:50 (Cảnh 5):** Terminal font lớn chạy `ecdsa_nonce_reuse_poc.py` (`k=6, d_A=5`, `0.0367 ms`) & `npm test` (`17/17 passed`).

---

## Phần 5 — Bộ 10 Câu Hỏi Vấn Đáp Trọng Tâm

1. **Tại sao chọn Next.js + Neon Postgres + SSE trên Vercel?** Serverless Vercel cần CSDL ACID bền vững như Neon Postgres (`FOR UPDATE SKIP LOCKED` cho OPK); SSE (`Last-Event-ID`) chạy mượt qua HTTPS không cần dựng thêm cụm WebSocket phụ, còn bài đo tải 5.000 VUs được tách ra node WS riêng.
2. **Làm sao bảo vệ khóa riêng Curve25519 trong trình duyệt?** P-256 dùng Web Crypto `extractable: false`, còn Curve25519 được bọc mã hóa bằng **Master Wrapping Key `AES-256-GCM (extractable: false)`** gắn AAD theo `userId` trong `IndexedDB v2` (kiểm chứng ngay qua `F12 → Application → IndexedDB`).
3. **Tại sao kết quả đo Python `cryptography` P-256 tạo khóa/ký lại nhanh ngang Curve25519?** Do OpenSSL/Python trên x86-64 dùng tối ưu hợp ngữ `ecp_nistz256`, còn Curve25519 vẫn nhanh hơn ở `ECDH` (`0.0329 ms`), khóa gọn nhất (`32 B`) và hằng thời gian tự nhiên.
4. **Dùng `ChaCha20-Poly1305` (96-bit nonce) có sợ lặp nonce vượt ngưỡng `2³²` không?** Không, vì ngưỡng `2³²` áp dụng cho cùng 1 khóa `K_enc`; giao thức của nhóm sinh `EK_A` mới để `HKDF-SHA256` tạo `K_enc` riêng cho mỗi tin nhắn.
5. **Hai nút kiểm tra trong Ngăn ổ khóa có tạo cửa hậu trên Server không?** Hoàn toàn không; cả 2 chạy cô lập 100% trong RAM trình duyệt (`safety-number.ts`).
6. **Tại sao k6 Smoke Vercel có `p(95) = 1.73s` trong khi k6 Local chỉ `4.76 ms`?** Smoke Vercel đo HTTP xuyên vùng từ Việt Nam tới máy chủ Mỹ (`iad1`) + cold-start Neon `SELECT 1` (`med = 498 ms`, `0%` lỗi); Local đo định tuyến WebSocket + Zod trên LAN loopback.
7. **Tại sao k6 Profile A dùng gói dựng sẵn (`SharedArray`) và giữ kết nối bền?** Để tránh Goja VM k6 nghẽn RAM trước Server (~10 MB/VU nếu tự ký ECC) và tránh cạn cổng tạm `TIME_WAIT` trên Windows, đo đúng tải máy chủ.
8. **Đăng nhập trên máy mới tinh chưa có khóa thì sao?** Hiển thị hộp thoại *"Thiết bị mới chưa có khóa bí mật"* gọi `POST /api/v1/keys/reset`, đồng thời phía đối tác tự động bật cảnh báo đổi mã bảo mật.
9. **Hạn chế trung thực của MVP?** Chưa có Double Ratchet (PCS), tin cậy lần đầu (TOFU) cần đối chiếu Safety Number 60 chữ số, và chưa bật Strict Nonce-based CSP ở `next.config.ts`.
10. **Vì sao xóa sạch dấu `()` và thuật ngữ khó trên màn hình chat chính?** Để giữ trải nghiệm tự nhiên như ứng dụng nhắn tin thật, đồng thời gói gọn 5 thuật ngữ chuẩn vào Ngăn ổ khóa (được kiểm tra tự động qua `tests/ui-vocabulary.test.ts`).
