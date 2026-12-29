# Báo cáo Lab 02 — SecureNotes (DÀN Ý, cần hoàn thiện rồi xuất PDF)

> Lưu ý đề bài: KHÔNG chèn mã nguồn vào báo cáo; phải có sơ đồ thiết kế + sơ đồ luồng;
> phải ghi tên + phiên bản của mọi thư viện/công cụ.

## 0. Thông tin nhóm — Nhóm 11
| MSSV | Họ tên | Phân công |
|---|---|---|
| 24120371 | Đỗ Hoàng Long | Xác thực người dùng: đăng ký/đăng nhập, Argon2id + salt/pepper, JWT, khóa tài khoản sau 5 lần sai; test xác thực; viết mục báo cáo tương ứng |
| 24120400 | Phan Lê Thành Nhân | Kiến trúc tổng thể, module mật mã chung (AES-256-GCM, KDF), mã hóa/giải mã ghi chú phía client; test mã hóa/giải mã; tổng hợp báo cáo |
| 24120444 | Nguyễn Việt Thắng | Chia sẻ qua URL tạm thời (tạo/xác thực URL, hết hạn, lượt xem, thu hồi, dọn dẹp), lưu trữ phía server; test giới hạn truy cập; viết mục báo cáo tương ứng |
| 24120451 | Hồ Sĩ Thi | Mã hóa đầu-cuối (X25519 + HKDF, khóa phiên), HTTPS/TLS + sinh chứng chỉ, giao diện CLI quản lý ghi chú; test E2E; viết mục báo cáo tương ứng |


## 1. Tổng quan ứng dụng
- Mục tiêu: nền tảng chia sẻ ghi chú (tập tin bất kỳ) với mã hóa phía client, xác thực, chia sẻ có thời hạn và chia sẻ đầu-cuối.
- Cách chạy từ mã nguồn: xem README (make, make test, các lệnh sn_client).
- Chức năng đã triển khai: register/login/logout, upload/list/download/delete, share-link (ttl, max-views), share-user (E2E), shares, unshare, open, receive.
- Tính năng nâng cao: HTTPS bắt buộc (TLS ≥ 1.2, xác minh chứng chỉ + hostname), khóa tài khoản 15 phút sau 5 lần đăng nhập sai, link dùng một lần (max-views), khóa trong URL fragment, chống timing khi đăng nhập user không tồn tại, AAD ràng buộc ciphertext với id, tự dọn share hết hạn.

## 2. Thiết kế và kiến trúc
### 2.1 Kiến trúc tổng thể
- TODO sơ đồ: Client CLI ⇄ HTTP/JSON ⇄ Server (REST API) ⇄ Store (db.json + blobs/)
- Nguyên tắc: server "zero-knowledge" — chỉ giữ ciphertext, khóa đã bọc, khóa công khai.

### 2.2 Công nghệ & phiên bản
| Thành phần | Tên | Phiên bản | Ghi chú/đánh giá độ tin cậy |
|---|---|---|---|
| Ngôn ngữ | C++ | C++20 | |
| Trình biên dịch | GCC (g++) | 15.2.0 (Ubuntu 15.2.0-16ubuntu1) | |
| Thư viện mật mã | OpenSSL (libcrypto) | 3.5.5 | dự án lâu đời, FIPS 140-3 provider, được dùng rộng rãi |
| HTTP | cpp-httplib | 0.18.3 | header-only |
| JSON | nlohmann/json | 3.11.3 | header-only |
| Build | GNU Make | TODO `make --version` | |
| Kiểm thử | bash + curl + tự viết test runner | TODO | |

### 2.3 Thiết kế mật mã (mỗi mục nêu: thuật toán, tham số, lý do chọn)
- Dẫn xuất khóa từ mật khẩu (Argon2id t=3, m=64MiB, p=1 → HKDF-SHA256 → auth_key / enc_key). Lý do tách 2 khóa: server không bao giờ có được enc_key.
- Lưu mật khẩu: Argon2id (t=2, m=19MiB, p=1 — theo OWASP), salt 16B ngẫu nhiên, pepper 32B (tham số *secret* của Argon2, lưu ngoài DB).
- JWT HS256: claims sub/iat/exp/jti, TTL 1h; từ chối alg khác (chống `alg=none`).
- Chống brute-force: đếm lần sai liên tiếp (tăng trước khi băm để các yêu cầu song song không vượt giới hạn), đủ 5 → khóa 15 phút; khóa tạm thời thay vì vĩnh viễn để tránh kẻ xấu cố ý khóa tài khoản người khác (DoS). Hạn chế: chỉ áp dụng cho username tồn tại → có thể dò username (ghi vào cải tiến).
- Kênh truyền: HTTPS (cpp-httplib SSLServer trên OpenSSL), TLS ≥ 1.2, chứng chỉ ECDSA P-256 ký bởi CA nội bộ (scripts/gen_certs.sh); client từ chối URL http:// và chứng chỉ không tin cậy.
- Chọn mode AES: so sánh ECB/CBC/CTR/GCM → chọn GCM (AEAD: bí mật + toàn vẹn). Nonce 96-bit ngẫu nhiên; mỗi ghi chú một khóa nên không lo trùng nonce. Định dạng: version|nonce|ciphertext|tag; AAD = version + ngữ cảnh (note id).
- Hệ phân cấp khóa: enc_key → (bọc) note_key → (mã hóa) nội dung.
- Chia sẻ link: khóa riêng cho mỗi link, khóa trong `#fragment`.
- E2E: X25519 ephemeral-static, HKDF(salt = eph_pub‖recipient_pub, info = note id) → khóa phiên dùng một lần; xóa khóa tạm (OPENSSL_cleanse).
- TODO sơ đồ luồng: đăng ký, đăng nhập, upload, tạo link, mở link, chia sẻ E2E, nhận E2E.

### 2.4 API server
| Method | Path | Auth | Mô tả |
|---|---|---|---|
| POST | /api/register | – | tạo tài khoản |
| POST | /api/login | – | trả JWT + khóa định danh đã bọc |
| GET | /api/users/{u}/pubkey | JWT | khóa công khai X25519 |
| GET/POST | /api/notes | JWT | liệt kê / tải lên |
| GET/DELETE | /api/notes/{id} | JWT (chủ sở hữu) | tải về / xóa |
| POST | /api/notes/{id}/shares | JWT (chủ sở hữu) | tạo share link/user |
| GET | /api/shares | JWT | share của tôi / gửi cho tôi |
| DELETE | /api/shares/{token} | JWT (chủ sở hữu) | thu hồi |
| GET | /api/s/{token} | – (link) / JWT người nhận (user) | truy cập share, kiểm tra hạn + lượt xem |

## 3. Chi tiết cài đặt
- TODO: các trick/tối ưu (ví dụ: băm Argon2 ngoài vùng khóa mutex; ghi file nguyên tử tmp+rename; dummy hash để cân bằng thời gian). Có số liệu đo nếu được.

## 4. Thách thức và giải pháp
- TODO (ví dụ: lưu khóa ghi chú để người dùng đăng nhập lại vẫn giải mã được → bọc bằng enc_key; server không được thấy khóa link → dùng URL fragment; ...)

## 5. Kiểm thử
- Công cụ: test runner tự viết (C++) + bash/curl.
- Unit test (`project_02_test/test_crypto.cpp`): base64, KAT SHA-256/HMAC (RFC 4231), AES-GCM round-trip/tamper/sai khóa/sai AAD, Argon2 salt/pepper, X25519, luồng E2E (bên thứ ba không giải mã được), JWT (hết hạn, giả mạo, alg=none), kiểm tra đầu vào.
- Integration test (`project_02_test/integration_test.sh`): HTTPS (từ chối http://, từ chối CA lạ), khóa tài khoản sau 5 lần sai, đăng ký/đăng nhập (kể cả lỗi), server không chứa plaintext/mật khẩu, sửa ciphertext bị phát hiện, link hết hạn, link một lần, thu hồi, E2E giữa 2 user, user thứ 3 không truy cập được, xóa ghi chú.
- TODO: chèn kết quả chạy (`make test`) — hiện tại: 195/195 unit checks, 52/52 integration checks, 29/29 E2E checks (`e2e_test.sh`).

## 6. Cải tiến tương lai
- Đã có TOFU + `--fingerprint`; còn thiếu: xác thực người gửi trong chia sẻ E2E (chữ ký Ed25519 hoặc thêm DH tĩnh-tĩnh).
- Giới hạn theo IP, chống dò username qua cơ chế khóa; thu hồi JWT (blacklist jti), refresh token.
- Mã hóa streaming cho file lớn; SQLite thay cho JSON; đổi mật khẩu (bọc lại khóa).
- Chia sẻ có yêu cầu mật khẩu cho link.
