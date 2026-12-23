# Unpack thủ công `HelloWorld_mpress.exe` (MPRESS 32-bit)

> Môi trường: VM `REMWorkstationVM`, IDA Pro 9.1, x32dbg, Scylla x86 v0.9.8.
> File bên trong vô hại: chỉ in `Hello World!`. Rất hợp để luyện tay.

**Muốn làm ngay:** xem bảng mục 1, rồi làm **mục 4**.

---

## 1. Kết quả cần nhớ

| Mục | Giá trị |
|---|---|
| Entry point (packed) | `0x408268`, lệnh `pusha` |
| Cửa ra stub 1 | `0x408508`: `jmp 402895` |
| Tail jump (stub 2) | **`0x4029B8`**: `jmp 4015B4` |
| **OEP** | **`0x4015B4`** (RVA `0x15B4`) |
| IAT | **VA `0x403000`, size `0xF8`**, 55 hàm |
| `main()` | `0x401000` (**không phải OEP**) |

File kết quả `HelloWorld_SCY.exe` chạy và in ra y hệt bản gốc.

---

## 2. Thông tin mẫu

| Thuộc tính | Giá trị |
|---|---|
| Đường dẫn (VM) | `C:\Users\REM\Desktop\HelloWorld_mpress.exe` |
| Kích thước | 7.680 byte |
| MD5 | `82da3a7b9151c329f2d3ca1c35d3aac3` |
| SHA-256 | `7a71f40aa4e39e7bd31d8d4ca17cb26356c87d30ada63103756e06a06c0758cd` |
| Kiến trúc | PE32 (x86), console |
| ImageBase | `0x400000` |
| ASLR | **Tắt** (DllCharacteristics `0x8100`), địa chỉ cố định |

### Dấu hiệu đóng gói

| Section | VA | Virtual size | Raw size | Quyền | Entropy |
|---|---|---|---|---|---|
| `.MPRESS1` | `0x401000` | `0x7000` | `0x1400` | RWX | 7,48 |
| `.MPRESS2` | `0x408000` | `0x517` | `0x600` | RWX | 5,29 |
| `.rsrc` | `0x409000` | `0x1D8` | `0x200` | RW | 4,70 |

- Tên section `.MPRESS1`/`.MPRESS2` lộ luôn packer. Khi tên bị đổi, dựa vào entropy cao và virtual size lớn hơn raw size nhiều.
- Mỗi DLL chỉ import một hàm mồi, thêm `GetModuleHandleA` và `GetProcAddress`.
- IDA chỉ thấy 4 hàm.

---

## 3. MPRESS hoạt động thế nào

Điểm khác UPX: MPRESS có **2 tầng stub**, và tầng 2 **chưa tồn tại trên đĩa**.

```
start 408268  pusha
   │   chuyển dữ liệu nén về cuối vùng, gọi sub_4082FC giải nén ra 401000
   │   sửa lại đích các lệnh call/jmp (E8/E9)
   │   ghi đè chính 408268 bằng "jmp 408508"
   ▼
408508  jmp 402895            ← trên đĩa 402895 là dữ liệu nén
   ▼
402895  (stub 2) dựng IAT bằng GetModuleHandleA/GetProcAddress
   │   xóa tên API sau khi dùng
   │   sửa quyền section trong header
   ▼
4029B7  popa
4029B8  jmp 4015B4            ← tail jump
   ▼
4015B4  OEP
```

| Đoạn | Địa chỉ | Lệnh nhận diện |
|---|---|---|
| Lưu thanh ghi | `0x408268` | `pusha` |
| Giải nén (kiểu LZ) | `0x4082FC`–`0x408505` | Hàm lớn duy nhất, nhiều `shr`/`and` |
| Sửa call/jmp | `0x4082A0`–`0x4082D5` | `and al, 0FEh` ; `cmp al, 0E8h` |
| Ghi đè entry | `0x4082D7`–`0x4082EB` | `mov al, 0E9h` ; `stosb` |
| Dựng IAT | `0x40295D`–`0x4029A0` | `lodsd` ; `cmp eax, -1` ; `call` ; `stosd` |
| Khôi phục | `0x4029B7` | `popa` |

---

## 4. THỰC HÀNH: từng bước

> Snapshot VM trước. Khi tới OEP, **không bấm F9**.

### Bước 1 — Đọc stub trong IDA (tĩnh)

1. Tại `start`, bấm `Space` để xem dạng text. Lệnh đầu tiên là `pusha`.
2. Cuộn xuống `0x4082F7`: `jmp loc_408508`.
3. `G` → `408508`: `jmp near ptr byte_402895`.
4. Bấm Enter vào đích: chỉ thấy byte vô nghĩa, vì đây là dữ liệu đang nén.

✅ **Kết luận:** không tìm được OEP chỉ bằng cách nhìn tĩnh. Phải cho stub 1 chạy trước.

Bạn có thể làm bước 2–4 bằng **một trong hai cách**. Nên làm cả hai.

### Cách A — Mẹo ESP với x32dbg (nhanh, dùng được cho nhiều packer)

`pusha` cất 8 thanh ghi lên stack. Stub phải `popa` để lấy lại trước khi vào chương trình thật. Vậy cứ đặt bẫy vào chỗ đã cất.

1. Mở `HelloWorld_mpress.exe` bằng **x32dbg**. Bấm `F9` tới khi dừng ở `408268`.
2. Bấm **`F8` một lần** qua `pusha`.
   ✅ EIP = `408269`, ESP **giảm đúng `0x20`**. Máy mình: `19FF84` → `19FF64`.
3. Chuột phải **ESP** → *Follow in Dump*.
4. Trong Dump, bôi đen 4 byte đầu → chuột phải → *Breakpoint → Hardware, Access → Dword*.
5. Bấm **`F9`**.
   ✅ Dừng ở **`4029B8`**, lệnh `jmp 4015B4`. ESP trở về giá trị ban đầu (`19FF84`).
6. Xóa hardware breakpoint (tab *Breakpoints*).
7. Bấm **`F7` một lần**.
   ✅ EIP = **`4015B4`**.

### Cách B — Đi qua 2 tầng bằng IDA debugger

1. `G` → `408508`, bấm `F2`. *Debugger → Select debugger → Local Windows debugger*. Bấm `F9`.
   ✅ EIP = `408508`. Stub 1 đã giải nén xong.
2. Bấm `F7`.
   ✅ EIP = `402895`. Giờ ở đây đã có code. Bấm `C` nếu IDA vẫn hiện dữ liệu.
3. Cuộn xuống, tìm `popa` ngay trước một `jmp` xa.
   ✅ `4029B7 popa` và `4029B8 jmp 4015B4`.
4. Đặt con trỏ ở `4029B8`, bấm `F4` (chạy tới con trỏ), rồi `F7`.
   ✅ EIP = **`4015B4`**.

> **Bẫy:** đừng đặt breakpoint `F2` ở `4029B8` ngay từ đầu. Lúc đó địa chỉ này chưa có code thật, và stub 1 sẽ ghi đè mất breakpoint. Phải tới `408508` trước.

### Bước 5 — Xác nhận đúng OEP

```asm
4015B4  E8 C5 03 00 00   call ___security_init_cookie
4015B9  E9 74 FE FF FF   jmp  __scrt_common_main_seh
```

Một `call` rồi một `jmp` là entry chuẩn của Visual C++ 32-bit.

### Bước 6 — Dump bằng Scylla

1. Giữ nguyên debugger ở `4015B4`. Mở **Scylla x86** (không dùng x64).
2. *Attach to an active process* → `HelloWorld_mpress.exe`.
3. **OEP**: `004015B4`.
4. Bấm **IAT Autosearch**. Nếu Scylla hỏi về kết quả *Advanced*, chọn **No**.
   ✅ Ra khoảng `VA 00402FFC, Size 104`. Vùng này **hơi rộng quá**.
5. **Sửa tay**: VA = **`00403000`**, Size = **`F8`**.
6. Bấm **Get Imports**.
   ✅ 55 hàm, không có mục *invalid*.
7. Bấm **Dump** → `HelloWorld_dump.exe`.
8. Bấm **Fix Dump** → chọn `HelloWorld_dump.exe` → ra file `_SCY.exe`.

**Vì sao phải sửa IAT?** Sau IAT, tại `0x4030FC` có con trỏ `0x401A06`. Nó trỏ vào code của chính chương trình, không phải API, nên Scylla ghi thành import rác `?`. Nếu không muốn sửa số, chuột phải vào dòng lỗi → *Cut thunk*.

| DLL | Bắt đầu | Số hàm |
|---|---|---|
| kernel32 | `0x403000` | 12 |
| msvcp140 | `0x403034` | 13 |
| vcruntime140 | `0x40306C` | 6 |
| crt-heap / locale / math | `0x403088` / `0x403090` / `0x403098` | 1 / 1 / 1 |
| crt-runtime | `0x4030A0` | 19 |
| crt-stdio | `0x4030F0` | 2 |

Scylla gộp các DLL `api-ms-win-crt-*` thành `ucrtbase.dll` (24 hàm). Vài tên cũng khác (`_Exit` thay cho `_exit`, `operator>>` thay cho `operator<<`) vì các hàm đó dùng chung địa chỉ. Đây là bình thường.

### Bước 7 — Nghiệm thu

1. Tắt debugger. Chạy file `_SCY.exe` trong `cmd`.
   ✅ In `Hello World!` rồi `Press Enter to exit...`
2. Mở bằng IDA.
   ✅ 78 hàm, có `_main` ở `0x401000`.
3. Nếu chương trình lỗi khi ghi dữ liệu, dùng CFF Explorer kiểm tra Characteristics của `.MPRESS1` là `E00000E0`. Bản dump thô có giá trị `600000E0` (mất quyền ghi); Scylla đã trả lại quyền ghi ở bước Fix Dump trong lần mình làm.

---

## 5. Kết quả chạy thử

| File | Kết quả |
|---|---|
| Bản gốc | Chạy đúng |
| `HelloWorld_dump.exe` (chưa sửa IAT) | Crash `0xC0000005` |
| `HelloWorld_SCY_autosearch.exe` (còn import `?`) | Không khởi động, `0xC0000135` (thiếu DLL) |
| **`HelloWorld_SCY.exe`** | **Chạy đúng, giống bản gốc** |

### File bạn dump trước đây

`Desktop\HelloWorld_mpress_dump_SCY.exe` có IAT đúng cả 55 hàm, nhưng **EP là `0x401000`**. Đó là `main()`, không phải OEP. Vào thẳng `main()` sẽ bỏ qua phần khởi tạo của CRT. Khi mình chạy thử, file không in gì và treo tới khi hết 6 giây.

**Cách sửa:** CFF Explorer → *Optional Header* → *AddressOfEntryPoint* = `000015B4`. Hoặc trong HxD, offset `0x68`: `00 10 00 00` → `B4 15 00 00`. Mình đã thử trên một bản sao và file chạy đúng; file của bạn chưa bị sửa.

---

## 6. Bài tập

| # | Bài |
|---|---|
| 1 | Làm lại cách A không nhìn báo cáo, đặt mục tiêu dưới 5 phút |
| 2 | Tại `408508`, xem lại byte ở `408268`. Nó đã đổi thành gì, và để làm gì? |
| 3 | Đặt `F2` ở `4029B8` ngay từ đầu rồi chạy. Giải thích điều xảy ra |
| 4 | Dump khi đang ở `402895` thay vì OEP. IAT ở `403000` có gì khác? |
| 5 | Sửa file `_SCY.exe` cũ của bạn để chạy được |

<details>
<summary><b>Đáp án</b></summary>

1. Dừng ở `4029B8`, F7 tới `4015B4`.
2. `E9 9B 02 00 00`, tức `jmp 408508`. Nếu entry được gọi lại, stub bỏ qua bước giải nén. Stub 2 cũng tự làm như vậy: `402895` thành `E9 1E 01 00 00`, tức `jmp 4029B8`.
3. Breakpoint bị dữ liệu giải nén ghi đè nên không dừng, chương trình chạy luôn.
4. IAT chưa được stub 2 điền địa chỉ API, nên Scylla không dựng được import.
5. Đổi EP từ `1000` thành `15B4` (mục 5).

</details>

### So sánh với brbbot (UPX)

| | UPX (brbbot) | MPRESS |
|---|---|---|
| Số tầng stub | 1 | 2 |
| Thấy OEP khi xem tĩnh | Có | Không |
| Lưu thanh ghi | 4 lệnh `push` (x64) | `pusha` (x86) |
| ASLR | Bật, phải tắt | Tắt sẵn |
| Lỗi hay gặp | Quyền `.data` | IAT dư 1 mục |
| Mẹo ESP/RSP | Dùng được (chưa chạy thử) | **Đã chạy thử, đúng** |

---

## 7. Sản phẩm (trong VM)

`C:\Users\REM\Desktop\mpress_unpack\`

| File | Mô tả |
|---|---|
| **`HelloWorld_SCY.exe`** | **Kết quả cuối**, SHA-256 `09cf9dbe0d2d0b7ccd7e678159049c2d8b2109e9780cd7cfb1af0b8cb5b06a59` |
| `HelloWorld_dump.exe` | Dump thô |
| `HelloWorld_SCY_autosearch.exe` | Ví dụ lỗi: còn import `?` |
| `mem_0x408508.bin` | Bộ nhớ ngay sau stub 1 |
| `mem_oep.bin` | Bộ nhớ tại OEP |
| `manual.py`, `ctl32.py`, `scy.cs`, `scy.exe` | Công cụ tự động hóa mẹo ESP và dump |

Mình thực hiện bằng script điều khiển tiến trình và gọi thư viện Scylla, không bấm qua giao diện. Các giá trị thanh ghi là số đo thật; riêng ESP có thể khác trên máy bạn.
