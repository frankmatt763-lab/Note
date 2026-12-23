# Unpack thủ công `HelloWorld_pack9.exe` (UPX 32-bit, ASLR bật)

> Môi trường: VM `REMWorkstationVM`, IDA Pro 9.1, x32dbg, Scylla x86 v0.9.8, UPX 3.96.
> File bên trong vô hại: chỉ in `Hello World!`.

**Muốn làm ngay:** xem mục 1, rồi làm **mục 4**.

---

## 1. Kết quả cần nhớ

| Mục | Giá trị (khi ASLR tắt, base `0x400000`) |
|---|---|
| Entry point (packed) | `0x4092B0`, lệnh `pusha` |
| Dừng sau `popa` | `0x409457` |
| Tail jump | **`0x409464`**: `jmp 4015B4` |
| **OEP** | **`0x4015B4`** (RVA `0x15B4`) |
| IAT | **VA `0x403000`, size `0xF8`**, 55 hàm |
| Byte điều khiển ASLR | File offset **`0x156`**: `40` → `00` |

**Bài học chính của mẫu này là ASLR.** Dump đúng, IAT đúng, OEP đúng mà vẫn crash nếu quên tắt ASLR.

---

## 2. Thông tin mẫu

| Thuộc tính | Giá trị |
|---|---|
| Đường dẫn (VM) | `C:\Users\REM\Desktop\HelloWorld_pack9.exe` |
| Kích thước | 8.192 byte |
| MD5 | `8b0d8ba1aa9eca02e0e30d6aba0363e2` |
| SHA-256 | `30f5d6ec3c6d98baf864436c555e73cf5399bf89027037c14d3943197e72c5c8` |
| Kiến trúc | PE32 (x86), console |
| DllCharacteristics | `0x8140`, có `DYNAMIC_BASE`: **ASLR bật** |

| Section | VA | Virtual size | Raw size | Entropy |
|---|---|---|---|---|
| `UPX0` | `0x401000` | `0x7000` | **`0`** | – |
| `UPX1` | `0x408000` | `0x2000` | `0x1600` | 7,52 |
| `.rsrc` | `0x40A000` | `0x1000` | `0x600` | 3,97 |

Dấu hiệu UPX: tên section, magic `UPX!` tại file offset `0x3E0` (ngay trước là phiên bản `5.30`), `UPX0` rỗng trên đĩa. Tên và magic còn nguyên, nên `upx -d` nhận ra file.

---

## 3. Stub UPX 32-bit

| Giai đoạn | Địa chỉ | Lệnh nhận diện |
|---|---|---|
| 1. Lưu thanh ghi | `0x4092B0` | `pusha` |
| 2. Đặt con trỏ | `0x4092B1` | `mov esi, 408000` ; `lea edi, [esi-7000h]` |
| 3. Giải nén NRV2B | `0x4092C0`–`0x409375` | `add ebx, ebx` ; `adc ebx, ebx` |
| 4. Sửa call/jmp | `0x40937A`–`0x4093AC` | `sub al, 0E8h` ; `cmp al, 1` |
| 5. Dựng IAT | `0x4093AE`–`0x4093EE` | `call [esi+92B8h]` (LoadLibraryA), `call [esi+92C0h]` (GetProcAddress) |
| 6. Relocation | `0x4093F6`–`0x409425` | `xchg al, ah` ; `rol eax, 10h` ; `add eax, esi` |
| 7. Sửa header | `0x409427`–`0x409455` | `and byte ptr [eax], 7Fh` |
| 8. Khôi phục | `0x409456` | **`popa`** |
| 9. Xóa stack | `0x409457`–`0x409461` | Vòng `push 0` |
| 10. **Tail jump** | **`0x409464`** | **`jmp 4015B4`** |

Giai đoạn 6 là lý do bản packed chạy được với ASLR: **stub tự cộng base thực tế vào các con trỏ**. Khi đã unpack, không còn ai làm việc đó nữa.

---

## 4. THỰC HÀNH: từng bước

> Snapshot VM trước. Khi tới OEP, **không bấm F9**.

### Bước 1 — Tắt ASLR trên bản sao

1. Copy file thành `HelloWorld_pack9_noaslr.exe`.
2. Mở bằng HxD, `Ctrl+G` → `156`. Đổi `40` thành `00`. Lưu.

   Hoặc CFF Explorer → *Optional Header* → *DllCharacteristics* → bỏ *DLL can move*.

✅ DllCharacteristics: `8140` → `8100`. File vẫn chạy bình thường.

### Bước 2 — Tìm tail jump trong IDA (tĩnh)

1. Mở bản sao bằng IDA, tới `start`, bấm `Space`.
2. Cuộn xuống cuối stub.

✅ `409456 popa`, vòng `push 0`, rồi `409464 jmp near ptr dword_4015B4`. Khác MPRESS: với UPX, **thấy OEP ngay khi đọc tĩnh**.

### Bước 3 — Tới OEP bằng mẹo ESP (x32dbg)

1. Mở bản sao bằng **x32dbg**, `F9` tới khi dừng ở `4092B0`.
2. `F8` một lần qua `pusha`.
   ✅ EIP = `4092B1`, ESP giảm đúng `0x20` (máy mình: `19FF84` → `19FF64`).
3. Chuột phải **ESP** → *Follow in Dump*. Bôi đen 4 byte đầu → *Breakpoint → Hardware, Access → Dword*.
4. `F9`.
   ✅ Dừng ở **`409457`**, ngay sau `popa`. ESP trở về `19FF84`.
5. Xóa hardware breakpoint.
6. Đặt con trỏ vào `409464`, bấm **`F4`**. Lệnh này bỏ qua vòng `push 0`.
7. Bấm **`F7` một lần**.
   ✅ EIP = **`4015B4`**: `call` rồi `jmp`.

**Cách nhanh hơn:** đặt `F2` thẳng ở `409464` rồi `F9`. Với UPX làm vậy được, vì dữ liệu giải nén không ghi đè lên stub.

### Bước 4 — Dump và sửa IAT (Scylla x86)

1. Giữ debugger ở `4015B4`. Scylla x86 → chọn tiến trình.
2. OEP: `004015B4` → *IAT Autosearch*.
   ✅ Ra `VA 00402FFC, Size 104`: hơi rộng quá.
3. Sửa tay: VA = **`00403000`**, Size = **`F8`** → *Get Imports*.
   ✅ 55 hàm, không có *invalid*.
4. *Dump*, rồi *Fix Dump*.

Lý do phải sửa số giống hệt mẫu MPRESS: tại `0x4030FC` có con trỏ vào code của chính chương trình, không phải API.

### Bước 5 — Nghiệm thu

1. Chạy file `_SCY.exe` trong `cmd`.
   ✅ `Hello World!` và `Press Enter to exit...`
2. Kiểm tra DllCharacteristics là `8100`.

---

## 5. Bẫy ASLR: đã chứng minh bằng thực nghiệm

| File | Import | EP | ASLR | Kết quả |
|---|---|---|---|---|
| Bản packed gốc | – | stub | Bật | Chạy đúng (stub tự relocate) |
| `HelloWorld_pack9_upxd.exe` (từ `upx -d`) | Đúng | `15B4` | **Bật** | **Crash `0xC0000005`** |
| Cùng file, chỉ đổi byte `0x156` | Đúng | `15B4` | Tắt | **Chạy đúng** |
| `HelloWorld_pack9_SCY.exe` (mình làm) | Đúng | `15B4` | Tắt | Chạy đúng |

Chỉ khác nhau một bit mà một bên crash, một bên chạy. File đã unpack chứa con trỏ tuyệt đối theo base cũ nhưng không còn relocation đầy đủ, nên khi Windows nạp ở base khác, các con trỏ trỏ sai chỗ.

### Các bản dump cũ của bạn (trên Desktop)

| File | Kết quả | Lý do |
|---|---|---|
| `..._dump1_SCY.exe` | ✅ **Chạy đúng** | ASLR đã tắt, IAT đúng |
| `..._dump_SCY.exe` | ❌ Crash | **ASLR còn bật**, mọi thứ khác đúng |
| `..._dump.exe`, `..._dump1.exe` | ❌ Crash | Chưa *Fix Dump* |
| `..._dump-new.exe` | ❌ Crash | Chưa *Fix Dump*, và EP vẫn là stub `92B0` |

**Sửa `..._dump_SCY.exe`:** HxD, offset `0x156`, `40` → `00`. Mình đã thử trên một bản sao và file chạy đúng. File gốc của bạn không bị sửa.

Các bản dump này có ImageBase `0xFF0000` vì bạn dump khi ASLR đang bật. Điều đó không sai, miễn là file kết quả tắt ASLR.

---

## 6. Cách nhanh: `upx -d`

```
"C:\Program Files\Various\upx.exe" -d -o out.exe HelloWorld_pack9.exe
```

Sau đó đổi byte `0x156` từ `40` thành `00`. `.text` và `.data` của kết quả trùng từng byte với bộ nhớ lúc dừng ở OEP.

---

## 7. Bài tập

| # | Bài |
|---|---|
| 1 | Làm lại bước 1–5 không nhìn báo cáo |
| 2 | Bỏ qua bước 1, unpack khi ASLR bật. Tính OEP và IAT theo base thực tế |
| 3 | Sửa `..._dump_SCY.exe` cũ của bạn cho chạy được |
| 4 | Vì sao bản packed chạy được với ASLR còn bản unpack thì không? |
| 5 | Đặt `F2` ở tail jump ngay từ đầu: vì sao được với UPX mà không được với MPRESS? |

<details>
<summary><b>Đáp án</b></summary>

1. Dừng ở `409457`, tail jump `409464`, OEP `4015B4`.
2. OEP = base + `15B4`, IAT = base + `3000`. Với base `FF0000`: `FF15B4` và `FF3000`. Nhớ tắt ASLR ở file kết quả.
3. Offset `0x156`: `40` → `00`.
4. Stub tự relocate ở giai đoạn 6. Bản unpack không còn stub và thiếu bảng relocation.
5. Stub UPX nằm sẵn trên đĩa và không bị ghi đè. Tail jump của MPRESS nằm trong vùng chỉ xuất hiện sau khi giải nén.

</details>

### So sánh ba mẫu đã làm

| | brbbot | MPRESS | pack9 |
|---|---|---|---|
| Packer | UPX x64, đổi tên section | MPRESS x86 | UPX x86 |
| `upx -d` | Phải sửa header trước | Không áp dụng | Chạy ngay |
| Lưu thanh ghi | 4 `push` | `pusha` | `pusha` |
| Thấy OEP khi đọc tĩnh | Có | Không | Có |
| ASLR | Bật, phải tắt | Tắt sẵn | **Bật, phải tắt** |
| Bẫy chính | Quyền ghi `.data` | IAT dư 1 mục | ASLR + IAT dư 1 mục |

**Danh sách kiểm tra sau mỗi lần unpack:** đúng OEP → import không có *invalid* → ASLR đã tắt → `.data` ghi được → chạy thử (chỉ với file vô hại).

---

## 8. Sản phẩm (trong VM)

`C:\Users\REM\Desktop\pack9_unpack\`

| File | Mô tả | SHA-256 |
|---|---|---|
| **`HelloWorld_pack9_SCY.exe`** | **Kết quả unpack thủ công** | `3278fa5efc50e24e80c8b6797d578b2fa2cface8beb1e78784b1566f1e2e69dc` |
| `HelloWorld_pack9_upxd_noaslr.exe` | Kết quả `upx -d` đã tắt ASLR, đẹp nhất để đọc trong IDA | `5e7615c0ef0a4a1056993c19d68610a28a377242bbfa3bcae5ac8d933f80b520` |
| `HelloWorld_pack9_upxd.exe` | Ví dụ lỗi: ASLR còn bật | `baf439af6daf50e567816c0cec2e81aba53191a39a9d7bdb6b3f0530c6c8c41c` |
| `HelloWorld_pack9_noaslr.exe` | Bản packed đã tắt ASLR, để luyện mục 4 | – |

Mình thực hiện bằng script dùng cùng mẹo ESP và thư viện Scylla, không bấm qua giao diện. Tên nút có thể hơi khác, và giá trị ESP có thể khác trên máy bạn.
