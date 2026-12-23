# Bài tập 2 — ".git" lộ qua HTTP (không có quyền shell trên server)

## Bối cảnh

Hệ thống **AssetTrack** (quản lý tài sản nội bộ) bị ghi nhận sự cố giống bài
tập trước: attacker đăng nhập quản trị thành công **ngay lần thử đầu tiên**.

Lần này bạn **KHÔNG được cấp sẵn mã nguồn**, và quan trọng hơn: bạn **không
có bất kỳ quyền thực thi lệnh nào trên server của AssetTrack** — đúng như
tình huống thật khi làm TI/OSINT từ bên ngoài. Thứ duy nhất bạn có là:

- Một địa chỉ web: `http://localhost:8080` (mô phỏng server production)
- Trình duyệt / `curl` / các công cụ chạy trên **máy của chính bạn**

Nhiệm vụ: tự tìm ra vì sao, rồi tái hiện lại việc đăng nhập thành công vào
`http://localhost:8001` trong **đúng 1 lần thử**.

## Quy tắc

1. **Không mở trực tiếp các file trong `exposed-server/` hay `webapp/`** để
   xem trộm — hãy coi như bạn chỉ nhìn thấy 2 địa chỉ HTTP ở trên, giống một
   attacker/analyst từ xa thực sự.
2. Mọi thao tác điều tra chỉ được thực hiện **từ máy của bạn**, nhắm vào
   `http://localhost:8080` — không có SSH, không có shell trên "server".

## Khởi động môi trường

Mở 2 terminal:
```bash
# Terminal 1 - khoi dong "server production" bi lo .git
./exposed-server-start.sh

# Terminal 2 - khoi dong he thong dang nhap that su
cd webapp && ./start_target_app.sh
```

## Các bước gợi ý

### Bước 1 — Trinh sát bề mặt (recon)
```bash
curl -I http://localhost:8080/
curl -s http://localhost:8080/ | head -20
```
Đây là một trang web tĩnh bình thường. Thử dò thêm các đường dẫn "nhạy cảm"
thường bị lộ do deploy sai cách:
```bash
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8080/.git/HEAD
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8080/.env
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8080/.git/config
```
(Trong thực tế bước này thường được tự động hoá bằng `gobuster`/`dirsearch`
với wordlist chứa các path như `.git/HEAD`, `.git/config`, `.env`, `.svn/`,
`backup.zip`...)

Nếu một path trả về **200 OK** thay vì 404 → bạn vừa tìm ra một **source code
disclosure vulnerability** (CWE-527 / `.git` exposure).

### Bước 2 — Tải repo về máy bạn qua HTTP (không cần shell trên server)
Dùng công cụ `git-dumper` (cài bằng `pip install git-dumper`):
```bash
git-dumper http://localhost:8080/.git/ ./dump
```
Công cụ này chỉ gửi các request `GET` HTTP bình thường (y hệt trình duyệt) để
lấy từng object trong `.git/objects/...`, rồi **dựng lại repo hoàn chỉnh**
ngay trên máy bạn — không đụng gì tới server mục tiêu ngoài các GET request.

> Thử trước xem `git clone http://localhost:8080/.git/` có chạy được không —
> và lý giải vì sao nó thường thất bại trong tình huống này (gợi ý: server
> không được cấu hình "smart HTTP"/"dumb HTTP" đúng cách cho git, nó chỉ đơn
> thuần serve file tĩnh).

### Bước 3 — Điều tra lịch sử commit (như bài tập 1)
```bash
cd dump
git log --oneline --all
git log -p --follow -- config.py
```
Tìm commit "đáng ngờ" chứa credential, và commit "fix" sau đó.

### Bước 4 — Tìm hiểu NGUYÊN NHÂN GỐC vì sao `.git` bị lộ
Gợi ý: xem kỹ các file khác trong repo ngoài `config.py` — có file nào liên
quan tới quy trình **deploy** không? Nó có thể giải thích chính xác vì sao
`.git` lại nằm chung với webroot.

### Bước 5 — Xác nhận
Dùng credential tìm được, đăng nhập vào `http://localhost:8001` **đúng 1
lần**.

## Câu hỏi phân tích

1. Root cause lần này có **2 lớp nguyên nhân** (một ở tầng mã nguồn, một ở
   tầng quy trình/hạ tầng vận hành) — hãy mô tả rõ cả hai và chỉ ra bằng
   chứng (file/commit nào) cho mỗi lớp.
2. Vì sao `git clone` thông thường thường **không** hoạt động được với một
   `.git` bị lộ kiểu này, trong khi `git-dumper` thì được? (gợi ý: "dumb
   HTTP protocol" cần `.git/info/refs` và `objects/info/packs` được tạo sẵn
   bằng `git update-server-info` — điều mà một deploy tình cờ thường không
   có)
3. Nếu không cài được `git-dumper`, bạn có thể tái hiện thủ công bằng cách
   nào (liệt kê các lệnh `curl`/`wget` tối thiểu cần dùng để lấy `HEAD`,
   `refs`, và từng object theo hash)?
4. Đề xuất khắc phục: ngoài việc rotate credential, biện pháp nào ngăn chặn
   triệt để việc `.git` bị serve như file tĩnh (ở tầng web server, ở tầng
   quy trình CI/CD, và ở tầng kiểm thử định kỳ)?
5. Loại công cụ nào (dirbuster/gobuster/nuclei template) có thể giúp **tự
   động phát hiện hàng loạt** các server bị lộ `.git` trên diện rộng, phục vụ
   rà soát chủ động thay vì chờ sự cố?

Mở `DAP_AN.md` sau khi tự làm xong.
