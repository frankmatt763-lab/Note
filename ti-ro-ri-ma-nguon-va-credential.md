# TI: Vì sao attacker chỉ cần 1 lần đăng nhập là thành công?
### Phương pháp điều tra qua rò rỉ mã nguồn công khai

---

## 1. Đặt vấn đề

Một chỉ dấu rất đặc trưng trong điều tra TI (Threat Intelligence) là:

> SOC/log ghi nhận attacker truy cập trang đăng nhập và **đăng nhập thành
> công ngay từ lần thử đầu tiên** — không có brute-force, không có dò mật
> khẩu hàng loạt, không khai thác lỗ hổng kỹ thuật (SQLi, auth bypass...).

Khi không có dấu hiệu "dò tìm", gần như chắc chắn attacker **đã biết trước**
thông tin đăng nhập hợp lệ. Câu hỏi TI cần trả lời là: **họ lấy thông tin đó
từ đâu?** Nhiệm vụ của bạn (theo yêu cầu giảng viên) là tái hiện lại con
đường đó bằng cách tự đi tìm mã nguồn của ứng dụng trên các nền tảng công
khai, giống như một attacker/OSINT analyst sẽ làm.

---

## 2. Các giả thuyết (root cause) cần kiểm chứng

Khi mã nguồn của một ứng dụng web bị lộ ra ngoài (dù vô tình hay cố ý), có
nhiều lý do khiến 1 lần đăng nhập là đủ:

| # | Giả thuyết | Mô tả ngắn |
|---|---|---|
| 1 | **Hardcoded credential trong source** | Tài khoản/mật khẩu admin, DB, API được viết thẳng vào code (`config.py`, `application.properties`, `.php`, `appsettings.json`...) |
| 2 | **Secret "đã xoá" nhưng còn trong git history** | Dev tưởng xoá dòng code là xong, nhưng git lưu toàn bộ lịch sử commit |
| 3 | **File cấu hình/backup bị commit nhầm** | `.env`, `.env.bak`, `config.php.orig`, `wp-config.php.bak`, dump CSDL |
| 4 | **Thư mục `.git` lộ trên server production** | `https://target.com/.git/` truy cập được → tải toàn bộ repo về dù không có quyền |
| 5 | **Tài khoản test/default không bị gỡ khi lên production** | `admin/admin`, `test/test123`, backdoor "tạm" của dev quên xoá |
| 6 | **Secret trong code phía client (JS bundle)** | API key, token gắn cứng trong JavaScript build ra, ai cũng xem được qua View Source |
| 7 | **Rò rỉ qua CI/CD, log, hoặc Docker image** | Biến môi trường in ra log công khai (Jenkins, GitHub Actions log), hoặc secret bị bake cứng vào Docker image đẩy lên Docker Hub |
| 8 | **Rò rỉ qua tài liệu nội bộ public nhầm** | Postman collection, file Confluence/Notion export, file Excel chứa password được share công khai |
| 9 | **Repo từng public rồi chuyển private** | Dù chuyển lại private, bản sao/cache/fork đã tồn tại thì không thu hồi được |

Trong phần thực hành, bạn sẽ trực tiếp kiểm chứng giả thuyết **#2** (secret bị
"xoá" khỏi code nhưng vẫn còn trong lịch sử git) — đây là một trong những
nguyên nhân phổ biến và dễ bị bỏ sót nhất trong thực tế.

---

## 3. Quy trình điều tra (methodology)

### Bước 1 — Xác định phạm vi mục tiêu
- Tên miền, tên công ty/đơn vị, tên sản phẩm, tên nội bộ của ứng dụng.
- Danh sách nhân sự dev (từ LinkedIn, commit author, trang "About"/"Team").
- Công nghệ sử dụng (qua `Wappalyzer`, header HTTP, lỗi stack trace).

### Bước 2 — Tìm repo mã nguồn công khai
**Trên GitHub:**
- Tìm theo tên tổ chức: `org:ten-to-chuc`
- GitHub Code Search (search.github.com hoặc github.com/search?type=code):
  ```
  "ten-cong-ty" password
  "ten-cong-ty" api_key
  filename:.env
  filename:config.php
  ```
- Google dork bổ trợ:
  ```
  site:github.com "ten-cong-ty" password
  site:github.com "ten-cong-ty" "DB_PASSWORD"
  site:pastebin.com "ten-cong-ty"
  site:gitlab.com "ten-cong-ty"
  ```
- Công cụ tự động hoá dork: **GitDorker**, **Gitrob**, **truffleHog**,
  **gitleaks**, **git-secrets**, **shhgit** (quét realtime các push mới lên
  GitHub).

**Trên GitLab/Bitbucket:** cú pháp tìm kiếm tương tự, lưu ý nhiều tổ chức
dùng GitLab self-hosted nội bộ nhưng vẫn vô tình để project ở chế độ "Public".

**Qua dấu vết đã xoá:**
- **Wayback Machine** (web.archive.org): tra cứu các endpoint từng tồn tại,
  kể cả khi đã gỡ khỏi production — nhiều khi file `.env`, `.git/config` từng
  bị cache lại.
- **Google cache / "cached:"** cho các trang đã bị gỡ gần đây.
- **Shodan / Censys**: tìm server để lộ thư mục `.git/` hoặc file backup
  (dork ví dụ: `http.html:"index of /.git"`).

### Bước 3 — Nếu tìm thấy thư mục `.git` lộ trên server
Nếu một server production vô tình để lộ `http://target.com/.git/` (do deploy
bằng cách copy nguyên thư mục dự án, bao gồm cả `.git`), có thể tải toàn bộ
lịch sử repo về **mà không cần có quyền truy cập GitHub**:
```
git-dumper http://target.com/.git/ ./output
# hoặc
wget --mirror -I .git https://target.com/.git/
```

### Bước 4 — Khai thác lịch sử git (git forensics)
Đây là bước quan trọng nhất khi code hiện tại "trông có vẻ sạch":
```bash
git log --all --oneline              # xem toàn bộ commit, kể cả branch khác
git log -p --follow -- <file-nghi-ngo>
git show <commit-hash>
git log --diff-filter=D --summary    # tìm các file đã bị xoá hẳn
```
Quét tự động toàn bộ lịch sử bằng công cụ chuyên dụng:
```bash
trufflehog filesystem /path/to/repo --only-verified=false
gitleaks detect --source /path/to/repo -v
```
Hai công cụ này không chỉ nhìn code hiện tại mà quét **mọi commit trong lịch
sử**, rất hiệu quả để tìm đúng tình huống "đã fix nhưng còn trong history".

### Bước 5 — Kiểm tra mã nguồn phía client
- `View Source` / DevTools → tab Network/Sources trên trình duyệt.
- Tìm trong các file `.js` đã build: API key, token, endpoint nội bộ, comment
  debug còn sót (`// TODO: remove before prod`, `console.log(password)`).

### Bước 6 — Xác minh (verification) trước khi kết luận
- Không phải secret nào tìm được cũng còn **hiệu lực** (đã bị đổi, là giá trị
  mẫu/placeholder, hoặc thuộc môi trường test khác).
- Luôn thử nghiệm có kiểm soát, đúng phạm vi được phép, và đối chiếu với log
  thời điểm sự cố để xác nhận đây đúng là con đường attacker đã dùng.

### Bước 7 — Viết báo cáo TI
Một báo cáo TI tối thiểu cần có:
1. **Chỉ dấu ban đầu**: vì sao nghi ngờ (ví dụ: log chỉ có 1 lần login,
   không có brute-force).
2. **Nguồn rò rỉ xác định được**: link repo, commit hash, thời điểm public.
3. **Loại thông tin bị lộ**: tài khoản, mật khẩu, API key...
4. **Mức độ ảnh hưởng**: hệ thống nào bị ảnh hưởng, quyền hạn của tài khoản.
5. **Khuyến nghị khắc phục** (xem mục 5 bên dưới).

---

## 4. Công cụ hỗ trợ (tổng hợp)

| Mục đích | Công cụ |
|---|---|
| Tìm kiếm code trên GitHub nâng cao | GitHub Code Search, **GitDorker**, **Gitrob** |
| Quét secret trong lịch sử git | **truffleHog**, **gitleaks**, **git-secrets**, **detect-secrets** |
| Tải repo khi lộ thư mục `.git` trên web | **git-dumper**, **GitHack** |
| Giám sát realtime các push công khai | **shhgit** |
| Tra cứu nội dung/web đã gỡ | **Wayback Machine**, Google cache |
| Quét hạ tầng lộ dịch vụ/thư mục | **Shodan**, **Censys**, **FOFA** |
| Google/GitHub dorking | Google Hacking Database (GHDB), `site:` + `filename:` dork |
| Scan secret trong Docker image | **trufflehog docker**, `docker history`, `dive` |

---

## 5. Khuyến nghị khắc phục (remediation) — tổng quát

1. **Revoke & rotate** ngay secret bị lộ, bất kể đã "xoá" khỏi code hay chưa.
2. **Viết lại lịch sử git** (`git filter-repo`, BFG Repo-Cleaner) nếu secret
   còn trong history — nhưng nhớ: việc này không thu hồi được các bản sao đã
   tồn tại từ trước, nên rotate vẫn là bắt buộc.
3. **Secret scanning tự động**: pre-commit hook, CI/CD gate, GitHub push
   protection / secret scanning, GitLab Secret Detection.
4. **Dùng secret manager** (Vault, AWS/GCP Secrets Manager, SOPS) thay vì
   hardcode hoặc để biến môi trường thủ công không kiểm soát.
5. **Rà soát chính sách public/private repo** của tổ chức, đặc biệt với các
   repo từng public dù chỉ trong thời gian ngắn.
6. **Giám sát định kỳ (proactive monitoring)**: định kỳ quét GitHub/GitLab/
   Pastebin cho các từ khoá liên quan đến tổ chức để phát hiện sớm rò rỉ mới,
   thay vì chỉ phản ứng sau sự cố.

---

## 6. Bài tập thực hành đi kèm

Phần lý thuyết ở trên được minh hoạ bằng một bài lab cụ thể (xem `BAITAP.md`):
bạn sẽ được cấp một git repo mô phỏng ("mã nguồn tìm thấy trên GitHub") và
một web app đang chạy ("hệ thống production"). Nhiệm vụ: dùng chính kỹ thuật
ở **Bước 4** (git forensics) để tìm ra credential đã "bị xoá" khỏi code hiện
tại nhưng vẫn còn trong lịch sử commit, rồi dùng nó đăng nhập thành công
**đúng 1 lần** — tái hiện chính xác kịch bản TI đã nêu ở mục 1.

Làm theo thứ tự:
1. Đọc `BAITAP.md` và tự thực hành (đừng mở đáp án trước).
2. Dùng các lệnh/công cụ ở mục 3–4 của tài liệu này.
3. Viết câu trả lời cho phần "Câu hỏi phân tích" trong `BAITAP.md`.
4. Đối chiếu với `DAP_AN.md`.
