# SecureNotes — Ứng dụng chia sẻ ghi chú bảo mật (Lab 02, Nhập môn mã hóa mật mã)

```
project_02_source/   mã nguồn C++ (server + client CLI) + Makefile
project_02_test/     unit test (test_crypto.cpp) + integration test (integration_test.sh)
project_02_report/   báo cáo (dàn ý: report_outline.md → xuất PDF khi nộp)
```

## Yêu cầu
- g++ ≥ 11 (hỗ trợ C++20), GNU make
- OpenSSL ≥ 3.2 (cần Argon2id; đã kiểm thử với 3.5.5) — Ubuntu: `sudo apt install libssl-dev`
- `curl`, `python3` (chỉ dùng trong integration test)

Thư viện header-only đã kèm sẵn trong `project_02_source/third_party/`:
cpp-httplib 0.18.3, nlohmann/json 3.11.3.

## Build & test
```bash
cd project_02_source
make            # build/sn_server, build/sn_client
make certs      # sinh CA + chứng chỉ server dev vào ./certs (chỉ cần 1 lần)
make test       # unit + integration + E2E test
make e2e        # chỉ test E2E / TLS / CLI
```

## Chạy thử
```bash
# terminal 1
./build/sn_server --port 8443 --data ./server_data --secret ./server_secret.json \
                  --cert ./certs/server.crt --key ./certs/server.key

# terminal 2 — client tin CA dev (hoặc dùng --ca ./certs/ca.crt mỗi lệnh)
mkdir -p ~/.securenotes && cp certs/ca.crt ~/.securenotes/ca.crt
./build/sn_client register alice
./build/sn_client login alice
./build/sn_client upload ~/report.pdf             # in ra note id
./build/sn_client list
./build/sn_client share-link <id> --ttl 600 --max-views 3   # in ra URL tạm thời
./build/sn_client open 'https://localhost:8443/s/<token>#k=<key>' out.pdf
./build/sn_client share-user <id> bob --ttl 3600  # chia sẻ đầu-cuối cho bob
./build/sn_client fingerprint bob                 # so khớp với `whoami` của bob qua kênh khác
./build/sn_client share-user <id> bob --fingerprint <fp>
./build/sn_client forget-key bob                  # khi bob thật sự đổi khóa
./build/sn_client shares
./build/sn_client unshare <token>
./build/sn_client delete <id>
```
Dùng `SN_HOME=<dir>` để giả lập nhiều người dùng trên cùng một máy.
Chạy trong mạng LAN: `scripts/gen_certs.sh ./certs IP:<ip-máy-server>` rồi `--host 0.0.0.0`, client dùng `--server https://<ip>:8443`.

## Tóm tắt thiết kế mật mã
| Thành phần | Cơ chế |
|---|---|
| Khóa người dùng | Client: Argon2id(password, salt=SHA256(username)) → HKDF → `auth_key` (gửi server) + `enc_key` (không rời client) |
| Lưu mật khẩu | Server: Argon2id(auth_key, salt ngẫu nhiên 16B, pepper 32B làm *secret*), so sánh constant-time |
| Phiên làm việc | JWT HS256 (chỉ chấp nhận HS256), hết hạn sau 1 giờ |
| Chống dò mật khẩu | Sai 5 lần liên tiếp → khóa tài khoản 15 phút (HTTP 429) |
| Kênh truyền | HTTPS bắt buộc (TLS ≥ 1.2), client xác minh chứng chỉ + hostname theo CA |
| Mã hóa ghi chú | AES-256-GCM, mỗi ghi chú 1 khóa ngẫu nhiên; khóa ghi chú được bọc bằng `enc_key`; AAD gắn với note id |
| Chia sẻ qua URL | Mã hóa lại bằng khóa mới; khóa nằm trong fragment `#k=` (không gửi lên server); server kiểm tra hạn + số lượt xem |
| Chia sẻ đầu-cuối | X25519 (khóa tạm của người gửi × khóa định danh của người nhận) → HKDF → khóa phiên; khóa tạm + khóa phiên bị xóa sau khi dùng |
| Ghim khóa người nhận | Trust-on-first-use: nhớ khóa công khai lần đầu, từ chối nếu server đổi khóa |
| Dọn dẹp | Luồng nền xóa share hết hạn mỗi 30 giây; link `max_views` tự hủy sau lượt cuối |
