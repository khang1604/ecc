# ECC-E2EE-Chat — Hệ Thống Truyền Tin Mã Hóa Đầu Cuối & Chữ Ký Số Trên Đường Cong Elliptic

> **Trạng thái hiện tại:** **M1.5 — Đã chốt thiết kế giao diện tối giản & kiến trúc triển khai Vercel (`Next.js App Router` + `Neon Postgres` + `SSE Realtime`).** Chuẩn bị bước vào giai đoạn cài đặt môi trường và viết mã nguồn.

## 1. Tổng Quan Dự Án

Dự án này là hệ thống thực nghiệm cho đồ án **"Ứng dụng Mật mã Đường cong Elliptic (ECC) trong Truyền tin Mã hóa Đầu cuối (E2EE) và Chữ ký số"**, được thiết kế bám sát báo cáo nghiên cứu chính thức và bộ tài liệu học thuật chuẩn hóa (NIST, IETF RFC, CRYPTREC, arXiv).

Hệ thống minh chứng thực tế 4 trụ cột an toàn thông tin (**Confidentiality, Integrity, Authentication, Non-repudiation**) thông qua:
1. **Ứng dụng Web Chat E2EE deploy trực tiếp trên Vercel (Zero-Knowledge Server):** Toàn bộ khóa bí mật, thỏa thuận khóa (`ECDH` / `X25519`), dẫn xuất khóa (`HKDF-SHA256`), mã hóa xác thực (`AES-256-GCM` / `ChaCha20-Poly1305`) và ký số (`ECDSA RFC 6979` / `Ed25519`) đều thực thi 100% tại trình duyệt (`IndexedDB`); máy chủ Vercel chỉ xác thực phiên, phân phối Prekey Bundle trên Neon Postgres và đẩy gói tin bản mã qua SSE Realtime.
2. **Giao diện nhắn tin Dark Minimal tối giản cho thuyết trình:** 1 màn hình chat 2 cột gọn sạch; **Ngăn ổ khóa ẩn** hiển thị thời gian đo `ms` thực tế của từng tin nhắn, dữ liệu bản mã lưu trên Neon Postgres, 2 nút kiểm tra sửa bản mã / giả mạo khóa cô lập phía Client, mã xác thực 60 chữ số + QR, và Menu `☰` cho phép đổi tức thì giữa **Curve25519** và **NIST P-256** cũng như xuất bảng số liệu **CSV/JSON** phục vụ báo cáo.
3. **Phòng Lab Toán học & Kiểm thử Tương thích (`crypto-lab/`):** Module Python thuần minh họa phép cộng điểm/nhân vô hướng trên trường hữu hạn nhỏ $\mathbb{F}_p$, PoC khai thác **ECDSA Nonce Reuse** khôi phục khóa riêng $d_A$, kiểm thử tương thích `PKCS#8` / `X.509` với OpenSSL & Web Crypto API, và Micro-benchmark.
4. **Bộ Kiểm thử Hiệu năng & Chịu tải WebSocket (`loadtest/`):** Kịch bản Grafana k6 đo tải đồng thời 5.000 VUs trên local benchmark target (`src/bench/ws-relay-server.ts`) và Smoke Test online (20–50 VUs) lên URL Vercel.

---

## 2. Bản Đồ Tài Liệu Đặc Tả Kỹ Thuật

Toàn bộ tài liệu thiết kế được tổ chức trong thư mục `docs/`:

| STT | Tài liệu | Nội dung trọng tâm |
| :--- | :--- | :--- |
| 01 | [01-PROJECT-SPEC.md](docs/01-PROJECT-SPEC.md) | Đặc tả yêu cầu hệ thống (SRS), phạm vi MVP vs Phase 2, Yêu cầu chức năng (FR) & phi chức năng (NFR), Tech Stack Vercel (`Next.js` + `Neon Postgres` + `SSE`) và tiêu chí nghiệm thu. |
| 02 | [02-CRYPTO-PROTOCOL.md](docs/02-CRYPTO-PROTOCOL.md) | Đặc tả chi tiết giao thức mật mã: 2 bộ thuật toán **Curve25519** & **NIST P-256**, cấu trúc khóa kép (Dual-Suite), PKV, Key Clamping, Prekey Offline, HKDF-SHA256, AEAD + AAD, ECDSA RFC 6979, Ed25519 và telemetry hiệu năng. |
| 03 | [03-SYSTEM-ARCHITECTURE.md](docs/03-SYSTEM-ARCHITECTURE.md) | Kiến trúc Next.js App Router trên Vercel Fluid Compute, SSE Realtime Stream, lược đồ 5 bảng Neon Postgres (`@neondatabase/serverless` SQL thuần), hợp đồng REST API (JSend) và quy tắc ngôn từ giao diện. |
| 04 | [04-SECURITY-THREAT-MODEL.md](docs/04-SECURITY-THREAT-MODEL.md) | Mô hình mối đe dọa STRIDE, phân tích lỗ hổng mật mã (MITM, Invalid Curve, Small-Subgroup, Nonce Reuse, HNP/CVE-2024-31497, EdDSA Double-Pubkey Oracle) và kiểm soát bảo mật AppSec (BOLA, SQL Rate Limit, không cửa hậu Server). |
| 05 | [05-TEST-AND-BENCHMARK.md](docs/05-TEST-AND-BENCHMARK.md) | Ma trận kiểm thử bảo mật (`SEC-01..SEC-07`), kiểm thử tương thích OpenSSL/WebCrypto (`INT-01..INT-04`), xuất số liệu CSV/JSON trên UI, benchmark vi mô và kịch bản chịu tải k6 (Smoke Vercel + 5.000 VUs local). |
| 06 | [06-ROADMAP-AND-PQC.md](docs/06-ROADMAP-AND-PQC.md) | Lộ trình triển khai theo Milestone (M1.5 → M5 và hướng mở rộng Phase 2 X3DH/Double Ratchet → MLS RFC 9420 → Hybrid PQC ML-KEM/X-Wing). |
| 07 | [07-REFERENCES.md](docs/07-REFERENCES.md) | Danh mục 40 tài liệu tham khảo chuẩn học thuật đã lọc từ 112 nguồn Notebook, phân loại rõ nguồn cốt lõi (Báo cáo & MVP) vs mở rộng (Phase 2) và bổ trợ. |
| 08 | [PROGRESS.md](docs/PROGRESS.md) | Nhật ký tiến độ dự án, các quyết định kiến trúc đã chốt cho Vercel và các bước tiếp theo. |

---

## 3. Cấu Trúc Thư Mục Dự Kiến (Full-Stack Next.js Trên Vercel)

```text
ecc-e2ee-chat/
├── README.md / AGENTS.md / .gitignore / .env.example
├── package.json / tsconfig.json / next.config.ts / vercel.ts
├── docs/                  # Bộ tài liệu đặc tả kỹ thuật (M1.5 đã đồng bộ)
├── src/
│   ├── app/               # Next.js App Router (1 màn hình Chat + /api/v1/* + SSE stream)
│   ├── features/          # UI modules (auth, chat, security-drawer, settings-menu)
│   ├── lib/
│   │   ├── crypto/        # Client-side Crypto Engine (P-256, Curve25519, Keystore, Telemetry)
│   │   ├── protocol/      # Shared Zod schemas (E2EE Envelope, JSend)
│   │   └── server/        # Neon lazy getSql(), SQL schema 5 bảng, Auth JWT, Rate Limit, Audit Log
│   └── bench/             # Local standalone WS relay target cho bài test k6 5.000 VUs
├── tests/                 # Bộ kiểm thử Vitest (SEC-01..SEC-05, SEC-07, BOLA, Atomic OPK Pop)
├── crypto-lab/            # Pure Python ECC Math Demo, Nonce Reuse PoC (SEC-06), OpenSSL Interop & Micro-benchmarks
└── loadtest/              # Kịch bản Grafana k6 (smoke-vercel.js & profile-a-local-5k.js)
```

---

## 4. Nguồn Đối Chiếu Chính

- **Báo cáo đồ án gốc:** *Báo cáo Nghiên cứu và Thực nghiệm Đồ án: Mật mã Đường cong Elliptic (ECC) – Từ Nền tảng Toán học đến Ứng dụng Truyền tin Bảo mật E2EE*.
- **Cơ sở tri thức nghiên cứu:** Gemini Notebook dự án (112 nguồn tài liệu gồm NIST SP 800-57/56A/131A, IETF RFC 5869/6979/7748/8032/9420, CRYPTREC, FIPS 203 ML-KEM, bài báo arXiv & NCC Group).
