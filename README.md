# ECC-E2EE-Chat — Ứng Dụng ECC Trong Truyền Tin E2EE Và Chữ Ký Số

> **Hệ thống thực nghiệm môn Bảo mật Thông tin — Trường Đại học Công nghệ TP. Hồ Chí Minh (HUTECH).**
> - **Live Demo:** https://ecc-rose.vercel.app
> - **GitHub Repository:** https://github.com/khang1604/ecc

## 1. Tổng Quan Đề Tài

`ECC-E2EE-Chat` là ứng dụng nhắn tin mã hóa đầu cuối (**End-to-End Encryption — E2EE**) trên nền tảng web ứng dụng mật mã đường cong elliptic (**ECC**) nhằm đảm bảo đồng thời **3 trụ cột bảo mật thông tin**: **Bí mật**, **Toàn vẹn** và **Xác thực**.

- **Máy chủ trung chuyển không nắm khóa giải mã:** Toàn bộ khóa bí mật và phép toán mật mã chạy 100% tại trình duyệt (`Web Crypto API`, `@noble/curves`, `@noble/ciphers`, `@noble/hashes`, `IndexedDB`). Máy chủ (`Next.js` trên Vercel + `Neon Postgres`) chỉ xác thực phiên (`bcrypt` + cookie `HttpOnly; Secure; SameSite=Strict`), phân phối khóa công khai và chuyển tiếp bản mã qua `Server-Sent Events`.
- **Hỗ trợ song song 2 bộ thuật toán ECC chuẩn (mức an toàn 128-bit):**
  - `Curve25519` (`X25519` + `HKDF-SHA256` + `ChaCha20-Poly1305` + `Ed25519`) — mặc định.
  - `NIST P-256` (`ECDH` + `HKDF-SHA256` + `AES-256-GCM` + `ECDSA`).
- **Bảo vệ khóa bí mật cục bộ:** Khóa `NIST P-256` lưu bằng `CryptoKey` không cho phép trích xuất (`extractable: false`); khóa bí mật `Curve25519` được mã hóa bọc bằng khóa chủ `AES-256-GCM` (`extractable: false`) kèm ràng buộc `AAD` theo mã người dùng.
- **Giao diện nền sáng (Light Mode, chuẩn tương phản WCAG 2.1):** Hỗ trợ đối chứng trực tiếp giữa chế độ **Đã mã hóa đầu cuối** và **Chưa mã hóa**, ngăn thông tin bảo mật hiển thị thời gian xử lý thực tế (`ms`), bản mã, chữ ký số và gói tin gốc 15 trường lưu trên máy chủ.
- **Phòng thí nghiệm toán học & tương thích chéo (`crypto-lab/`):** Minh họa toán học $\mathbb{F}_p$, kiểm chứng lỗ hổng tái sử dụng nonce trong `ECDSA` khôi phục khóa riêng, kiểm thử tương thích chéo `OpenSSL ↔ Web Crypto ↔ Python`, và đo hiệu năng `ECC` so với `RSA-3072`.

---

## 2. Cấu Trúc Thư Mục

```text
ecc-e2ee-chat/
├── package.json / tsconfig.json / next.config.ts / vercel.ts
├── .env.example / .gitignore / README.md
├── src/
│   ├── app/               # Next.js App Router (UI chat + /api/v1/* + SSE stream)
│   ├── features/          # Các thành phần giao diện (auth, chat, security-drawer, settings-menu)
│   └── lib/
│       ├── crypto/        # Lõi mật mã phía trình duyệt (Curve25519, NIST P-256, Keystore, Protocol)
│       ├── protocol/      # Schema Zod kiểm tra gói tin E2EE 15 trường & phản hồi JSend
│       └── server/        # Kết nối Neon Postgres tham số hóa, auth, rate-limit, audit-log
├── tests/                 # Bộ kiểm thử Vitest (3 tệp, 18/18 kịch bản đạt)
└── crypto-lab/            # ecc_fp_demo.py, ecdsa_nonce_reuse_poc.py, test_interop_openssl.py, benchmark_ecc.py
```

---

## 3. Lệnh Cài Đặt & Kiểm Thử

```powershell
# 1. Cài đặt phụ thuộc, kiểm tra kiểu, chạy bộ kiểm thử tự động (18/18) và build
npm install
npm run typecheck
npm test
npm run build

# 2. Chạy ứng dụng cục bộ (cần cấu hình .env từ .env.example)
npm run dev

# 3. Chạy phòng thí nghiệm toán học, kiểm chứng trùng nonce ECDSA, tương thích chéo OpenSSL và đo hiệu năng
python crypto-lab/ecc_fp_demo.py
python crypto-lab/ecdsa_nonce_reuse_poc.py
python -m unittest crypto-lab/test_interop_openssl.py -v
python crypto-lab/benchmark_ecc.py
```
