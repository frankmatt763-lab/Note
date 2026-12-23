# Bài tập 3 — Tìm credential qua Postman (collection/environment/docs)

## Bối cảnh

Hệ thống **HRConnect** (quản lý nhân sự nội bộ) cung cấp một REST API cho
đối tác tích hợp. Team dev từng public một **Postman Workspace** để đối tác
dễ tham khảo tài liệu API — và sau đó đã set lại private, nhưng dữ liệu từng
công khai vẫn còn trong tay bạn (y như một OSINT analyst đã kịp lưu lại
trước khi nó bị gỡ).

Lần này "chỗ tìm ra được" (theo lời giảng viên) không phải git, mà là
**Postman**. Nhiệm vụ: tìm ra API token hợp lệ và gọi thành công API quản
trị **ngay lần thử đầu tiên**.

Thư mục `leaked-docs/` chứa đúng những gì một OSINT analyst thường "nhặt"
được quanh một Postman workspace từng public — **không phải mọi file đều hữu
ích hoặc đúng**, một phần việc của bạn là phân biệt.

## Quy tắc

1. Chỉ được tương tác với hệ thống thật qua `http://localhost:9000` (dùng
   `curl`/Postman app của bạn), **không mở `api-server/start_api_server.sh`**
   để xem trộm token.
2. Khởi động hệ thống đích trước:
   ```bash
   cd api-server && ./start_api_server.sh
   ```

## Các bước gợi ý

### Bước 1 — Khảo sát "trang tài liệu công khai"
Mở file `leaked-docs/HRConnect-public-docs.html` bằng trình duyệt (đây là mô
phỏng một trang kiểu `documenter.getpostman.com/view/...` — trong thực tế
bạn sẽ tìm ra trang này bằng dork như:
```
site:documenter.getpostman.com "HRConnect"
"runs in postman" "HRConnect"
```
). Đọc kỹ từng endpoint, đặc biệt phần **"Example request"** — không phải
request nào trong tài liệu cũng chỉ hiển thị `{{bien}}` chung chung, có
request nào bị "lộ" giá trị thật không? Vì sao lại có sự khác biệt đó giữa
các endpoint?

### Bước 2 — Khảo sát bộ file export đi kèm
```bash
cat leaked-docs/HRConnect-API.postman_collection.json
cat leaked-docs/HRConnect-Staging.postman_environment.json
cat leaked-docs/HRConnect-Production.postman_environment.json
```
Bạn sẽ thấy **2 file environment** với 2 giá trị `api_token` khác nhau. Đừng
vội dùng đại một trong hai — hãy xác minh (verify) bằng thực nghiệm.

> Nếu có Postman cài trên máy: thử import cả 3 file (`File > Import`), chọn
> lần lượt từng Environment ở góc trên bên phải rồi bấm "Send" cho request
> "Admin - Get Reports" để quan sát trực tiếp sự khác biệt.

### Bước 3 — Xác minh bằng `curl`
```bash
curl -s -H "Authorization: Bearer <token-tu-staging>" http://localhost:9000/api/admin/reports
curl -s -H "Authorization: Bearer <token-tu-production>" http://localhost:9000/api/admin/reports
```
Quan sát HTTP status code và nội dung trả về của từng lần gọi.

### Bước 4 — Gọi thành công đúng 1 lần
Dùng token đã xác minh là đúng, gọi **đúng 1 lần** tới endpoint quản trị và
xác nhận nhận được dữ liệu báo cáo thật.

## Câu hỏi phân tích

1. Trong 3 nguồn bạn có (trang docs HTML, collection JSON, 2 file
   environment JSON), nguồn nào thực sự tiết lộ token **còn hiệu lực**? Nguồn
   nào là bẫy/nhiễu? Giải thích dựa trên kết quả thực nghiệm ở Bước 3.
2. Vì sao file collection JSON (`HRConnect-API.postman_collection.json`)
   **không tự nó** tiết lộ được token, dù nó có chứa dòng
   `"Authorization: Bearer {{api_token}}"`? Vai trò của Environment trong
   Postman khác Collection ở điểm nào?
3. Trong trang tài liệu HTML, vì sao request "Users - List" chỉ hiện
   `{{api_token}}` còn request "Admin - Get Reports" lại hiện token thật? Suy
   luận xem điều gì trong quy trình làm việc của team dev có thể dẫn đến sự
   khác biệt này.
4. Postman có tính năng đánh dấu một biến là loại **"secret"** (thay vì
   "default"). Hãy tra cứu/suy luận: nếu `api_token` trong
   `HRConnect-Production.postman_environment.json` được đánh dấu là
   `"type": "secret"` ngay từ đầu, điều đó có thể đã ngăn chặn rò rỉ ở bước
   nào trong số các bước bạn vừa thực hiện?
5. Đề xuất 3 biện pháp khắc phục cụ thể cho loại rò rỉ qua Postman (khác với
   các biện pháp đã nêu ở 2 bài git trước).

Mở `DAP_AN.md` sau khi tự làm xong.
