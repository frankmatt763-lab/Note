# Đáp án & giải thích — Bài tập 3 (Postman leak)

## Đáp án kỹ thuật

Token hợp lệ (production, còn hiệu lực):
```
hrc_live_9f3a7bb21c4e4d8aa0d6f5b8e2c1a9d3
```
lấy từ `HRConnect-Production.postman_environment.json`, và **trùng khớp**
với giá trị bị lộ trực tiếp trong ví dụ curl của endpoint "Admin - Get
Reports" trên trang `HRConnect-public-docs.html`.

Token trong `HRConnect-Staging.postman_environment.json`
(`hrc_test_7a0d4c1e2b3f9988aa11bb22cc33dd44`) là **bẫy** — trả về `401
unauthorized` khi thử, vì hệ thống production ở `localhost:9000` chỉ chấp
nhận token production.

Gọi thành công:
```bash
curl -s -H "Authorization: Bearer hrc_live_9f3a7bb21c4e4d8aa0d6f5b8e2c1a9d3" \
  http://localhost:9000/api/admin/reports
```

## Giải thích từng câu hỏi

### 1. Nguồn nào thật, nguồn nào bẫy
- **Thật**: trang docs HTML (ví dụ curl của endpoint Admin) **và**
  `HRConnect-Production.postman_environment.json` — cả hai cùng cho ra 1
  giá trị, và giá trị đó được API chấp nhận (`200 OK`).
- **Bẫy**: `HRConnect-Staging.postman_environment.json` — đúng định dạng
  một token, nằm đúng chỗ (`api_token`), nhưng sai môi trường nên bị từ chối
  (`401`). Đây mô phỏng chính xác tình huống thực tế: không phải cứ "trông
  giống secret" là dùng được — luôn phải gọi thử để xác nhận.

### 2. Vì sao Collection JSON một mình không đủ
Trong Postman, **Collection** chỉ lưu *cấu trúc request* (method, URL,
header...) và dùng biến dạng `{{ten_bien}}` làm placeholder. **Environment**
mới là nơi lưu *giá trị thật* được gán cho từng biến. Hai khái niệm này tách
biệt có chủ đích (để 1 collection dùng chung được cho nhiều môi trường:
dev/staging/production) — nhưng hệ quả phụ là: nếu bạn chỉ vô tình làm lộ
Collection mà không lộ Environment, thực ra không có secret nào bị lộ cả.
Rò rỉ thật sự chỉ xảy ra khi **cả hai** cùng lộ, hoặc khi **giá trị đã được
resolve sẵn** xuất hiện ở nơi khác (chính là tình huống ở câu 3).

### 3. Vì sao "Admin - Get Reports" lộ token còn "Users - List" thì không
Tính năng "Example request/response" trong tài liệu Postman không phải lúc
nào cũng hiển thị placeholder gốc — nếu dev đã **thực sự gửi (Send)** request
đó ít nhất 1 lần và lưu lại làm ví dụ ("Save as Example"), Postman/trình tạo
tài liệu sẽ lưu **đúng request đã gửi thật**, bao gồm cả giá trị biến **đã
được resolve** tại thời điểm gửi — tức là token thật, không còn là
`{{api_token}}` nữa. Nhiều khả năng dev đã test thử endpoint quan trọng nhất
(Admin reports) và lưu lại ví dụ, trong khi endpoint Users chỉ được khai báo
mà chưa từng chạy thử/lưu ví dụ nên vẫn giữ nguyên placeholder.

→ Bài học TI quan trọng: **tài liệu API công khai (docs page) có thể nguy
hiểm hơn chính Collection/Environment export**, vì nó thường bị xem nhẹ
("chỉ là tài liệu tham khảo") trong khi thực chất có thể chứa dữ liệu đã
resolve.

### 4. Vai trò của kiểu biến "secret" trong Postman
Postman hỗ trợ đánh dấu một biến trong Environment là loại **`secret`** thay
vì `default`. Khi đó:
- Giá trị được **che (mask)** trên giao diện Postman, kể cả với chính người
  đang xem workspace (trừ khi chủ sở hữu chủ động bấm hiện).
- Quan trọng hơn: khi **export** environment ra file JSON hoặc khi
  **publish/share** workspace công khai, giá trị kiểu `secret` **không được
  đưa vào** bản export/bản public — chỉ có tên biến, không có giá trị.

Nếu `api_token` được đánh dấu `secret` ngay từ đầu, file
`HRConnect-Production.postman_environment.json` khi export ra sẽ **không
chứa giá trị thật** → chặn được đúng con đường rò rỉ ở Bước 2 của bài tập.
Tuy nhiên lưu ý: tính năng này **không** chặn được rò rỉ ở Bước 1 (trang
docs với ví dụ đã resolve sẵn), vì đó là một cơ chế lộ dữ liệu hoàn toàn khác
(dữ liệu đã "đóng băng" thành văn bản tĩnh tại thời điểm lưu ví dụ, không
còn liên kết động với biến môi trường nữa).

## Khuyến nghị khắc phục (đặc thù cho Postman)

1. **Đánh dấu mọi secret (token, password, key) là kiểu `secret`** trong
   Environment thay vì `default`, áp dụng ngay từ lúc tạo biến.
2. **Rà soát "Saved Examples" trước khi publish docs**: xoá hoặc thay thế
   giá trị đã resolve trong các ví dụ đã lưu bằng placeholder/giá trị giả
   trước khi bật "Publish documentation" hoặc chia sẻ workspace ở chế độ
   Public.
3. **Giới hạn phạm vi chia sẻ workspace**: dùng chế độ **Team/Private** mặc
   định; nếu bắt buộc phải public tài liệu cho đối tác ngoài, tách riêng một
   workspace **"docs-only"** không chứa Environment thật, chỉ chứa Collection
   với placeholder, và dùng tài khoản sandbox/token giới hạn quyền
   (rate-limited, không chạm dữ liệu thật) cho mọi ví dụ cần ghi lại.
4. (Bổ sung, áp dụng chung): dùng công cụ secret-scanning hỗ trợ quét cả
   file `.postman_collection.json`/`.postman_environment.json` (gitleaks và
   trufflehog đều có thể quét các file này như file JSON thông thường nếu
   chúng vô tình bị commit vào git).
