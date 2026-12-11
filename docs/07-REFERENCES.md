# 07 — Danh Mục Tài Liệu Tham Khảo Chuẩn Hóa (Classified References)

Tài liệu này tổng hợp **40 nguồn tài liệu uy tín** (36 tiêu chuẩn, bài báo khoa học, bài giảng đại học + 4 tài liệu kỹ thuật bổ trợ) đã được rà soát và lọc từ **112 nguồn** trong Gemini Notebook của dự án, đồng thời phân loại rõ các nguồn **cốt lõi đã sử dụng trực tiếp** trong Báo cáo đồ án và bộ đặc tả kỹ thuật.

> **Tiêu chuẩn lọc:** Giữ lại các tiêu chuẩn quốc tế (NIST, IETF RFC, CRYPTREC, C2SP), bài báo khoa học (arXiv, PMC, Frontiers, CHES, ResearchGate publications, NIST Workshop, trường đại học), bài giảng đại học (MIT OCW, NTNU, PAWS), cơ sở dữ liệu mật mã (EFD), báo cáo nghiên cứu bảo mật (NCC Group) và tài liệu kỹ thuật chính thức (Grafana k6, Supabase). Đã loại bỏ ~70 nguồn không đạt chuẩn trích dẫn học thuật (Wikipedia, Reddit, Stack Exchange, GeeksforGeeks, blog tổng hợp, link ảnh lẻ và bản nháp nội bộ).

---

## Quy Ước Phân Loại & Thống Kê Nhanh

| Nhãn phân loại | Ý nghĩa sử dụng trong Báo cáo & Dự án | Số lượng |
| :--- | :--- | :---: |
| **`[Cốt lõi — Báo cáo & MVP]`** | Sử dụng trực tiếp làm cơ sở lý thuyết, công thức, tham số bảo mật hoặc kịch bản kiểm thử cho **Báo cáo Chương 1–4** và **Phase 1 MVP** (`docs/01`–`05`). | **17** |
| **`[Cốt lõi — Dự án]`** | Dẫn chứng bảo mật triển khai quan trọng đưa vào đặc tả kỹ thuật (`docs/02`, `docs/04`, `docs/05`) để phòng ngừa lỗ hổng thực tế. | **2** |
| **`[Mở rộng — Phase 2 / Nghiên cứu sâu]`** | Phục vụ phần định hướng tương lai (**MLS RFC 9420**, **Hybrid PQC ML-KEM / X-Wing**) và nghiên cứu tấn công/tối ưu nâng cao (`docs/06`). | **18** |
| **`[Bổ trợ — Bối cảnh & Thực nghiệm]`** | Nguồn chuyên gia/tài liệu chính hãng hỗ trợ bối cảnh lịch sử (nguồn gốc seed NIST P-256) và phương pháp benchmark hạ tầng. | **3** |

---

## 1. Tiêu Chuẩn & Đặc Tả Kỹ Thuật Chính Thức (NIST, IETF RFC, CRYPTREC, C2SP)

| # | Phân loại | Tài liệu & Nguồn (Notebook ID) | Ánh xạ Báo cáo & Đặc tả dự án | Liên kết trích dẫn |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **`[Cốt lõi — Báo cáo & MVP]`** | **NIST SP 800-57 Part 1 Rev. 5** — *Recommendation for Key Management: Part 1 – General* (#82, #83) | Báo cáo §1.2 (Mức an toàn 128-bit, RSA-3072 vs ECC-256); `01-PROJECT-SPEC.md`, `02-CRYPTO-PROTOCOL.md` | [Trang chuẩn](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) · [PDF](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-57pt1r5.pdf) |
| 2 | **`[Cốt lõi — Báo cáo & MVP]`** | **NIST SP 800-131A Rev. 2** — *Transitioning the Use of Cryptographic Algorithms and Key Lengths* (#92) | Báo cáo §1.2 (Chuyển đổi độ dài khóa); `01-PROJECT-SPEC.md` | [PDF](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf) |
| 3 | **`[Cốt lõi — Báo cáo & MVP]`** | **IETF RFC 6979** — *Deterministic Usage of DSA and ECDSA* (#76, #77; draft #110) | Báo cáo §3.3 & §4.2 KB2 (Sinh nonce ECDSA tất định HMAC-DRBG); `02-CRYPTO-PROTOCOL.md`, `04-SECURITY-THREAT-MODEL.md` | [RFC 6979](https://www.rfc-editor.org/info/rfc6979/) · [Draft](https://datatracker.ietf.org/doc/draft-pornin-deterministic-dsa/02/) |
| 4 | **`[Cốt lõi — Báo cáo & MVP]`** | **IETF RFC 8032** — *Edwards-Curve Digital Signature Algorithm (EdDSA)* (#78) | Báo cáo §2.3, §3.3, §4.3 (Ed25519 tránh lặp nonce & hiệu năng); `02-CRYPTO-PROTOCOL.md`, `05-TEST-AND-BENCHMARK.md` | [RFC 8032 (Chuẩn)](https://www.rfc-editor.org/info/rfc8032) · [Mirror (#78)](http://pike.lysator.liu.se/docs/ietf/rfc/80/rfc8032.xml) |
| 5 | **`[Cốt lõi — Báo cáo & MVP]`** | **CRYPTREC (Nhật Bản)** — *Evaluation of Security Level of Cryptography: ECDLP* (#40) | Báo cáo §1.2 & §2.2 (Đánh giá độ khó bài toán ECDLP); `02-CRYPTO-PROTOCOL.md` | [PDF](https://www.cryptrec.go.jp/exreport/cryptrec-ex-1028-2001.pdf) |
| 6 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **IETF RFC 9420** — *The Messaging Layer Security (MLS) Protocol* (#79) | Kiến trúc chat nhóm TreeKEM $O(\log N)$ (FS & PCS); `01-PROJECT-SPEC.md`, `06-ROADMAP-AND-PQC.md` | [RFC 9420](https://www.rfc-editor.org/info/rfc9420/) |
| 7 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **IETF Draft (`draft-ietf-mls-architecture`)** — *The MLS Architecture* (#109, #87) | Tách biệt Authentication Service (AS) & Delivery Service (DS); `06-ROADMAP-AND-PQC.md` | [IETF Draft](https://datatracker.ietf.org/doc/html/draft-ietf-mls-architecture) · [Docs](https://architecture.messaginglayersecurity.rocks/) |
| 8 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **NIST CSRC** — *Post-Quantum Cryptography Standardization Process* (#67) | Chuẩn hóa FIPS 203 (ML-KEM) phòng chống HNDL; `06-ROADMAP-AND-PQC.md` | [Link](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) |
| 9 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **CRYPTREC / PQShield (2025)** — *CRYPTREC: ML-KEM Evaluation Report* (#12) | Đánh giá an toàn & hiệu năng triển khai ML-KEM; `06-ROADMAP-AND-PQC.md` | [PDF](https://pqshield.com/wp-content/uploads/2026/03/cryptrec-ex-3502-2025.pdf) |
| 10 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **NIST CSRC Discussion Paper** — *The Transitioning of Cryptographic Algorithms and Key Sizes* (#17) | Tham khảo bối cảnh chuyển dịch chuẩn khóa công khai | [PDF](https://csrc.nist.gov/csrc/media/projects/key-management/documents/transitions/transitioning_cryptoalgos_070209.pdf) |
| 11 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **C2SP** — *Deterministic Key Generation* (#20) | Đặc tả sinh khóa tất định cho hệ thống mật mã hiện đại | [Link](https://c2sp.org/det-keygen) |

---

## 2. Bài Báo Khoa Học Về Toán Học ECC, Đường Cong & Tối Ưu Cài Đặt

| # | Phân loại | Tài liệu & Nguồn (Notebook ID) | Ánh xạ Báo cáo & Đặc tả dự án | Liên kết trích dẫn |
| :-: | :--- | :--- | :--- | :--- |
| 12 | **`[Cốt lõi — Báo cáo & MVP]`** | **Faster addition and doubling on elliptic curves** (`cr.yp.to`, #42) | Báo cáo §2.2–§2.3 (Công thức cộng/nhân đôi điểm nhanh, Jacobian & Edwards); `02-CRYPTO-PROTOCOL.md` | [PDF](https://cr.yp.to/newelliptic/newelliptic-20070716.pdf) |
| 13 | **`[Cốt lõi — Báo cáo & MVP]`** | **Montgomery curves and the Montgomery ladder** (`cr.yp.to`, #59) | Báo cáo §2.3 (Curve25519, Montgomery Ladder constant-time trên tọa độ $X$); `02-CRYPTO-PROTOCOL.md`, `04-SECURITY-THREAT-MODEL.md` | [PDF](http://cr.yp.to/papers/montladder-20170330.pdf) |
| 14 | **`[Cốt lõi — Báo cáo & MVP]`** | **Martin Kleppmann** — *Implementing Curve25519/X25519: A Tutorial on ECC* (#47) | Báo cáo §2.3 (Cofactor $h=8$, Small-Subgroup, Key Clamping & X25519); `02-CRYPTO-PROTOCOL.md`, `04-SECURITY-THREAT-MODEL.md` | [PDF](https://martin.kleppmann.com/papers/curve25519.pdf) |
| 15 | **`[Cốt lõi — Báo cáo & MVP]`** | **NIST Workshop (Mehmet Adalier)** — *Efficient and Secure ECC Implementation of Curve P-256* (#35) | Báo cáo §2.3 (NIST P-256, số nguyên tố Solinas, $a=-3$, hệ tọa độ Jacobian); `02-CRYPTO-PROTOCOL.md` | [PDF](https://csrc.nist.gov/csrc/media/events/workshop-on-elliptic-curve-cryptography-standards/documents/papers/session6-adalier-mehmet.pdf) |
| 16 | **`[Cốt lõi — Báo cáo & MVP]`** | **ANU (Richard P. Brent)** — *On the Efficiency of Pollard's Rho Method for Discrete Logarithms* (#64) | Báo cáo §1.2 & §2.2 (Độ phức tạp hàm mũ $\mathcal{O}(\sqrt{n})$ của Pollard's $\rho$); `01-PROJECT-SPEC.md` | [PDF](https://maths-people.anu.edu.au/brent/pd/rpb231.pdf) |
| 17 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **CHES 1999 (IIT Kharagpur)** — *Fast Multiplication on Elliptic Curves over GF(2ᵐ) without Precomputation* (#41) | Mở rộng lý thuyết nhân vô hướng trên trường nhị phân $\mathbb{F}_{2^m}$ | [PDF](https://cse.iitkgp.ac.in/~abhij/course/theory/CNT/Spring18/DM/FastECCCHES99.pdf) |
| 18 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **Florida Atlantic University** — *Efficient Algorithms and Architectures for Double Point Multiplication* (#33) | Tối ưu phép tính $u_1 G + u_2 Q_A$ trong xác minh ECDSA | [PDF](https://faculty.eng.fau.edu/azarderakhsh/files/2016/11/CS22016.pdf) |
| 19 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **University of Wollongong (UOW)** — *A New Generic Digital Signature Algorithm* (#3) | Cơ sở toán học so sánh các lược đồ chữ ký số tổng quát | [PDF](https://documents.uow.edu.au/~jennie/WEB/WEB11/2011_02.pdf) |
| 20 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **Information Technology Journal / Science Alert (2006)** — *ECC over Binary Finite Field GF(2ᵐ)* (#36) | Tham khảo trường hữu hạn nhị phân $\mathbb{F}_{2^m}$ | [Link](https://scialert.net/fulltext/index.php?doi=itj.2006.204.229) |
| 21 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **INAOE Institutional Repository** — *A Single Formula and its Implementation in FPGA for EC Point Addition* (#108) | Tối ưu triển khai phần cứng FPGA cho phép cộng điểm Affine | [PDF](https://inaoe.repositorioinstitucional.mx/jspui/bitstream/1009/1400/1/175.-CC.pdf) |
| 22 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **Frontiers in Blockchain (2025)** — *Improved blockchain-based ECDSA batch verification scheme* (#48) | Xác minh chữ ký ECDSA theo lô (batch verification) cho thông lượng lớn | [PDF](https://www.frontiersin.org/journals/blockchain/articles/10.3389/fbloc.2025.1495984/pdf) |

---

## 3. Nghiên Cứu Lỗ Hổng Bảo Mật: Nonce ECDSA, EdDSA, HNP & Xác Thực Khóa Công Khai

| # | Phân loại | Tài liệu & Nguồn (Notebook ID) | Ánh xạ Báo cáo & Đặc tả dự án | Liên kết trích dẫn |
| :-: | :--- | :--- | :--- | :--- |
| 23 | **`[Cốt lõi — Báo cáo & MVP]`** | **Instituto Superior Técnico (ULisboa)** — *Attacks on ECDSA when nonces are generated with a weak PRNG* (#8) | Báo cáo §3.3 & §4.2 KB2 (Khai thác ECDSA Nonce Reuse & PRNG yếu); `04-SECURITY-THREAT-MODEL.md`, `SEC-06` | [PDF](https://fenix.tecnico.ulisboa.pt/downloadFile/1407770020547034/Resumo-Alargado-78314.pdf) |
| 24 | **`[Cốt lõi — Báo cáo & MVP]`** | **ResearchGate (Publication)** — *Validation of Elliptic Curve Public Keys* (#96) | Quy trình 4 bước kiểm tra PKV chống Invalid Curve Attack; `02-CRYPTO-PROTOCOL.md`, `04-SECURITY-THREAT-MODEL.md`, `SEC-04` | [Link](https://www.researchgate.net/publication/221010502_Validation_of_Elliptic_Curve_Public_Keys) |
| 25 | **`[Cốt lõi — Báo cáo & MVP]`** | **NCC Group Research** — *An Illustrated Guide to Elliptic Curve Cryptography Validation* (#5) | Phân biệt PKV trên P-256 ($h=1$) vs X25519 ($h=8$, non-canonical input); `02-CRYPTO-PROTOCOL.md`, `04-SECURITY-THREAT-MODEL.md` | [Link](https://www.nccgroup.com/research/an-illustrated-guide-to-elliptic-curve-cryptography-validation/) |
| 26 | **`[Cốt lõi — Dự án]`** | **arXiv (`2308.15009v2`)** — *Double Public Key Signing Function Oracle Attack on EdDSA Software Implementations* (#25) | Yêu cầu thiết kế API ký Ed25519 gắn chặt cặp khóa (`KeyPair`); `02-CRYPTO-PROTOCOL.md`, `04-SECURITY-THREAT-MODEL.md`, `SEC-07` | [Link](https://arxiv.org/html/2308.15009v2) |
| 27 | **`[Cốt lõi — Dự án]`** | **arXiv (`2509.09331v1`)** — *On the Security of SSH Client Signatures* (#65) | Nghiên cứu PuTTY **CVE-2024-31497** (lệch 9 bit MSB P-521, lộ khóa sau 58–60 chữ ký) → quy tắc khớp hash/curve; `02-CRYPTO-PROTOCOL.md`, `04-SECURITY-THREAT-MODEL.md` | [Link](https://arxiv.org/html/2509.09331v1) |
| 28 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **arXiv (`2611.18449v1`)** — *Deterministic ECDSA on secp256k1: the RFC 6979 assumption, a counterexample, and deployed implementations* (#19) | Phân tích giả định an toàn RFC 6979 & kiểm toán `bits2octets`; `04-SECURITY-THREAT-MODEL.md` | [Link](https://arxiv.org/html/2611.18449v1) |
| 29 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **PMC (`PMC9857384`)** — *Solving HNP with One Bit Leakage: An Asymmetric Lattice Sieving Algorithm* (#85) | Tấn công lưới HNP khi rò rỉ 1 bit nonce; `04-SECURITY-THREAT-MODEL.md` | [Link](https://pmc.ncbi.nlm.nih.gov/articles/PMC9857384/) |
| 30 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **ResearchGate (Publication)** — *On Bounded Distance Decoding with Predicate: Breaking the "Lattice Barrier" for the Hidden Number Problem* (#63) | Lý thuyết giải bài toán số ẩn (HNP) bằng giảm cơ sở lưới LLL/BKZ | [Link](https://www.researchgate.net/publication/352416999_On_Bounded_Distance_Decoding_with_Predicate_Breaking_the_Lattice_Barrier_for_the_Hidden_Number_Problem) |

---

## 4. Mật Mã Hậu Lượng Tử (PQC) & Trao Đổi Khóa Lai (Hybrid KEM)

| # | Phân loại | Tài liệu & Nguồn (Notebook ID) | Ánh xạ Báo cáo & Đặc tả dự án | Liên kết trích dẫn |
| :-: | :--- | :--- | :--- | :--- |
| 31 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **Peter Schwabe (BSI, 2024)** — *X-Wing* (#105) | Kiến trúc Hybrid KEM (`X25519 + ML-KEM-768`) chống HNDL; `06-ROADMAP-AND-PQC.md` | [PDF](https://cryptojedi.org/peter/data/bsi-20241220.pdf) |
| 32 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **arXiv (`2508.01694v4`)** — *Performance and Storage Analysis of CRYSTALS-Kyber (ML-KEM) as a Post-Quantum Replacement for RSA and ECC* (#69) | Số liệu kích thước khóa/bản mã & chi phí CPU AVX2 của ML-KEM so với ECC/RSA; `06-ROADMAP-AND-PQC.md` | [Link](https://arxiv.org/html/2508.01694v4) |

---

## 5. Bài Giảng Đại Học & Cơ Sở Dữ Liệu Công Thức Mật Mã

| # | Phân loại | Tài liệu & Nguồn (Notebook ID) | Ánh xạ Báo cáo & Đặc tả dự án | Liên kết trích dẫn |
| :-: | :--- | :--- | :--- | :--- |
| 33 | **`[Cốt lõi — Báo cáo & MVP]`** | **MIT OpenCourseWare (`18.783`)** — *Lecture 2: The Group Law, Weierstrass, and Edwards Equations* (#1) | Báo cáo §2.1–§2.2 (Cấu trúc nhóm Abelian, Weierstrass & Edwards); `crypto-lab/` | [PDF](https://ocw.mit.edu/courses/18-783-elliptic-curves-spring-2021/597144daafd05ed68ba5145a505148cc_MIT18_783S21_notes2.pdf) |
| 34 | **`[Cốt lõi — Báo cáo & MVP]`** | **NTNU (`TTM4205`)** — *Randomness 3: Breaking ECDSA – Lecture 4* (#80) | Báo cáo §3.3 & §4.2 KB2 (Chứng minh đại số khôi phục khóa riêng từ lặp nonce); `05-TEST-AND-BENCHMARK.md` (`SEC-06`) | [PDF](https://pages.git.ntnu.no/ie-iik/ttm4205-web/2024-25/slides/L-4.pdf) |
| 35 | **`[Cốt lõi — Báo cáo & MVP]`** | **Hyperelliptic.org — Explicit-Formulas Database (EFD)** (#32, #49) | Báo cáo §2.3 (Công thức tính điểm tối ưu hệ tọa độ Jacobian cho Short Weierstrass); `02-CRYPTO-PROTOCOL.md` | [Short Weierstrass](https://www.hyperelliptic.org/EFD/g1p/auto-shortw.html) · [Jacobian](https://www.hyperelliptic.org/EFD/g12o/auto-shortw-jacobian.html) |
| 36 | `[Mở rộng — Phase 2 / Nghiên cứu sâu]` | **PAWS / Arizona Winter School (Kunzweiler)** — *Lecture 4: Elliptic Curve Cryptography* (#52) | Tài liệu tham khảo bổ sung về ECDLP, ECDH và ECDSA | [PDF](https://swc-math.github.io/aws/2026/PAWSKunzweiler/2025PAWSKunzweilerHandout4.pdf) |

---

## 6. Tài Liệu Kỹ Thuật Bổ Trợ Cho Thực Nghiệm & Bối Cảnh Lịch Sử

| # | Phân loại | Tài liệu & Nguồn (Notebook ID) | Ánh xạ Báo cáo & Đặc tả dự án | Liên kết trích dẫn |
| :-: | :--- | :--- | :--- | :--- |
| 37 | **`[Cốt lõi — Báo cáo & MVP]`** | **Grafana k6 Official Docs** — *WebSockets Load Testing* (#99) | Báo cáo §4.3 (Kiểm thử tải 5.000 VUs WebSocket, custom thresholds); `05-TEST-AND-BENCHMARK.md`, `loadtest/` | [Docs](https://grafana.com/docs/k6/latest/using-k6/protocols/websockets/) |
| 38 | `[Bổ trợ — Bối cảnh & Thực nghiệm]` | **Filippo Valsorda** — *Announcing the \$12k NIST Elliptic Curves Seeds Bounty* (#6) | Báo cáo §2.3 (Bối cảnh giải mã nguồn gốc seed sinh tham số $b$ của NIST P-256 từ `lrand48()` năm 1997) | [Link](https://words.filippo.io/seeds-bounty/) |
| 39 | `[Bổ trợ — Bối cảnh & Thực nghiệm]` | **Stephen A. Weis** — *How were the NIST ECDSA curve parameters generated?* (#45) | Báo cáo §2.3 (Minh bạch lịch sử khởi tạo tham số đường cong NIST P-256) | [Link](https://saweis.net/posts/nist-curve-seed-origins.html) |
| 40 | `[Bổ trợ — Bối cảnh & Thực nghiệm]` | **Supabase Official Docs** — *Realtime Benchmarks* (#9) | Tham chiếu phương pháp đo lường độ trễ & tải WebSocket quy mô lớn; `05-TEST-AND-BENCHMARK.md` | [Docs](https://supabase.com/docs/guides/realtime/benchmarks) |
