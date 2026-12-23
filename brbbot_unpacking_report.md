# Báo cáo 1/2 — Unpacking `brbbot.exe` (UPX bị sửa header)

> Môi trường: VM cách ly `REMWorkstationVM`, IDA Pro 9.1 (qua `ida-remote` MCP), Scylla x64 v0.9.8, UPX 3.96.
> Mẫu **LÀ mã độc sống** (bot/backdoor HTTP). Chỉ làm trong VM, snapshot trước, không copy mẫu hay file đã unpack sang host.
> Báo cáo 2/2 (reverse hành vi): `brbbot_reverse_report.md`.

**Muốn thực hành ngay:** đọc mục 0 và 2, rồi làm **mục 5** (thủ công bằng debugger), mục 6 (tĩnh trong IDA) và mục 8 (bài tập).

---

## 0. Tóm tắt

`brbbot.exe` được nén bằng **UPX 64-bit chuẩn, thuật toán NRV2B**. Tác giả chỉ đổi tên section `UPX0` thành **`NPX0`** để `upx -d` từ chối giải nén. Stub giải nén không bị sửa.

| Kết quả | Giá trị |
|---|---|
| **OEP** | **`0x140003F94`** (RVA `0x3F94`) |
| Lệnh nhảy tới OEP (tail jump) | `0x14001A6EC`: `E9 A3 98 FE FF` |
| IAT | `0x14000E000`, 115 hàm, 5 DLL |
| File sạch nhất để phân tích | `brbbot_unpacked.exe` |

Đã unpack bằng **3 cách độc lập**. `.text`, `.data`, `.pdata` thu được **giống nhau từng byte**:

1. Sửa 1 byte header rồi chạy `upx -d`.
2. Chạy tới OEP rồi dump và dựng lại IAT bằng Scylla.
3. Viết lại bộ giải nén bằng IDAPython, chạy trong IDA, không thực thi mẫu.

Có **hai bẫy** mà các hướng dẫn UPX thông thường ít nhắc tới:

- **ASLR:** file từ `upx -d` vẫn bật ASLR nhưng đã mất bảng relocation (mục 4.1).
- **Quyền section:** bản dump Scylla có `.data` không ghi được (mục 4.2).

---

## 1. Thông tin mẫu

| Thuộc tính | Giá trị |
|---|---|
| Đường dẫn (VM) | `C:\Users\REM\Desktop\Malware\Day4\brbbot.exe` |
| Kích thước | 36.864 byte |
| MD5 | `c6a4535a37f6adeac107b22d9d1220ba` |
| SHA-1 | `fbcb05e331d91cdca0bd1410bead0d2e91c18e5d` |
| SHA-256 | `f9227a44ea25a7ee8148e2d0532b14bb640f6dc52cb5b22a9f4fa7fa037417fa` |
| Kiến trúc | PE32+ (x64), subsystem GUI |
| ImageBase / SizeOfImage | `0x140000000` / `0x1C000` |
| Entry point (packed) | `0x14001A4A0` |
| DllCharacteristics | `0x8140`, có `DYNAMIC_BASE` (`0x40`) nên **ASLR bật** |
| Timestamp PE | 2015-02-25 06:12:18 UTC (có thể bị giả mạo) |

---

## 2. Dấu hiệu bị đóng gói

### 2.1. Section

| Section | VA | Virtual size | Raw size | Quyền | Entropy |
|---|---|---|---|---|---|
| **`NPX0`** | `0x140001000` | `0x11000` | **`0`** | RWX | – |
| **`UPX1`** | `0x140012000` | `0x9000` | `0x8800` | RWX | **7,89** |
| `.rsrc` | `0x14001B000` | `0x1000` | `0x400` | RW | 2,06 |

- `NPX0` rỗng trên đĩa nhưng chiếm `0x11000` trong RAM: đây là **vùng đích** để giải nén.
- `UPX1` entropy gần 8: đây là **dữ liệu nén**, stub nằm ở cuối.
- Entry point nằm ở cuối section thứ hai, không nằm trong section code đầu tiên.

### 2.2. Các dấu hiệu khác

- Trong IDA chỉ có **3 hàm** và không có chuỗi nào có nghĩa.
- Import chỉ còn vài hàm mồi: `LoadLibraryA`, `GetProcAddress`, `VirtualProtect`, `VirtualAlloc`, `VirtualFree`, `ExitProcess`, thêm 1 hàm cho mỗi DLL khác.
- Magic `UPX!` còn nguyên tại file offset `0x3E0`, ngay trước đó là phiên bản `3.91`.

### 2.3. Đọc UPX header (`0x3E0`)

```
55 50 58 21 | 0D | 24 | 02 | 08 | ...
 U  P  X  !   ver  fmt  mth  lvl
```

`fmt = 0x24` (36) là win64/pe. `mth = 2` là **NRV2B_LE32**, level 8. Bộ giải nén ở mục 6 dựa vào giá trị này.

### 2.4. Vì sao `upx -d` thất bại

```
upx: brbbot.exe: CantUnpackException: file is possibly modified/hacked/protected; take care!
```

UPX kiểm tra tên section. Tại file offset `0x1F0`, byte đầu là `4E` (`N`) thay vì `55` (`U`). Sửa lại đúng byte đó thì `upx -d` chạy bình thường.

---

## 3. Giải phẫu stub `start` (`0x14001A4A0`)

| Giai đoạn | Địa chỉ | Việc làm | Lệnh nhận diện |
|---|---|---|---|
| 1. Lưu thanh ghi | `0x14001A4A0` | 4 lệnh `push` | `push rbx/rsi/rdi/rbp` |
| 2. Đặt con trỏ | `0x14001A4A4` | RSI = nguồn, RDI = đích | `lea rsi, 140012000` ; `lea rdi, [rsi-11000h]` |
| 3. Giải nén NRV2B | `0x14001A510`–`0x14001A598` | Đọc từng bit, chép literal hoặc match | `add ebx, ebx` ; `adc ebx, ebx` |
| 3b. Copy match | `0x14001A4D2` | Chép từ `[rdi+rbp]` (RBP = khoảng cách âm) | `lea rax, [rdi+rbp]` |
| 4. Hoàn nguyên call/jmp | `0x14001A59A`–`0x14001A5EA` | Đổi địa chỉ tuyệt đối về tương đối trong `E8/E9/0F 8x` | `sub al, 0E8h` ; `bswap eax` |
| 5. Dựng IAT | `0x14001A5F0`–`0x14001A64B` | `LoadLibraryA` + `GetProcAddress` từng hàm | `call [rsi+1A0E0h]`, `call [rsi+1A0E8h]` |
| 6. Relocation | `0x14001A65B`–`0x14001A68B` | Cộng base thực tế vào 167 con trỏ | `bswap rax` ; `add rax, rsi` |
| 7. Sửa header | `0x14001A68D`–`0x14001A6D2` | `VirtualProtect` header, **xóa cờ WRITE** của 2 section | `and byte ptr [rax], 7Fh` |
| 8. Khôi phục | `0x14001A6D8` | 4 lệnh `pop`, ghi 0 lên stack đã dùng | `pop rbp/rdi/rsi/rbx` |
| 9. **Tail jump** | **`0x14001A6EC`** | **Nhảy tới OEP** | `jmp 140003F94` |

**Cách nhận ra tail jump** khi gặp packer cùng kiểu:

- Đích nhảy nằm ở section khác, trước khi chạy còn rỗng.
- Ngay trước đó có bộ `pop` đối xứng với `push` ở đầu stub.
- Sau lệnh `jmp` chỉ còn byte đệm.
- IDA hiển thị đích dưới dạng dữ liệu: `near ptr dword_140003F94`.

---

## 4. Kết quả thực nghiệm

Mẫu được chạy trong Job Object `KILL_ON_JOB_CLOSE`, bị khóa bằng `EB FE` ngay tại điểm dừng rồi bị kết thúc. **Payload không chạy lệnh nào.**

| Thử nghiệm | Base | Kết quả |
|---|---|---|
| Packed, ASLR bật, dừng tại tail jump | `0x7FF7475B0000` | Tới đúng `base+0x1A6EC` |
| Packed, ASLR tắt, dừng tại tail jump | `0x140000000` | RIP `0x14001A6EC`, RSP `0x14FF58` |
| `brbbot_upxd.exe`, dừng tại OEP | `0x7FF6D1650000` | Tới OEP, nhưng **con trỏ sai** (mục 4.1) |
| `brbbot_unpacked.exe`, dừng tại OEP | `0x140000000` | Đúng OEP, con trỏ đúng |
| `brbbot_dump_SCY_fixed.exe`, dừng tại OEP | `0x140000000` | Đúng OEP, con trỏ đúng, `.data` ghi được |

Byte tại OEP: `48 83 EC 28 E8 F7 49 00 00 48 83 C4 28 E9 52 FE`

```asm
140003F94  sub  rsp, 28h
140003F98  call __security_init_cookie
140003F9D  add  rsp, 28h
140003FA1  jmp  __tmainCRTStartup
```

Đây là entry point điển hình của MSVC x64, cho thấy OEP đúng.

### 4.1. Bẫy 1: ASLR sau `upx -d`

UPX đã chuyển bảng relocation gốc thành dạng riêng để stub xử lý (giai đoạn 6). Khi `upx -d` khôi phục file:

- cờ `DYNAMIC_BASE` vẫn bật;
- PE không còn relocation directory, nội dung `.reloc` toàn số 0.

Đo thực tế: file nạp ở `0x7FF6D1650000` nhưng con trỏ tại RVA `0xE3D8` vẫn là `0x140006EC4`, tức trỏ ra ngoài image. Dự đoán chương trình sẽ crash khi CRT dùng tới các con trỏ này (tôi dừng ở OEP nên không quan sát crash trực tiếp).

**Sửa:** xóa bit `0x40` của DllCharacteristics, tại file offset `0x146` đổi `40 81` thành `00 81`.

### 4.2. Bẫy 2: bản dump Scylla không ghi được `.data`

Giai đoạn 7 của stub xóa cờ WRITE trong header **trên RAM**. Scylla chép header đó ra file, nên `UPX1` có Characteristics `0x60000040`. Vùng này chứa `.data` tại `0x140012000`; đo được quyền trang là `0x20` (R-X). Payload sẽ lỗi access violation ở lần ghi biến toàn cục đầu tiên trong vùng này.

**Sửa:** đổi Characteristics của `UPX1` thành `0xE0000040`. Tại file offset `0x23F`, đổi byte `60` thành `E0`.

> "Chạy tới OEP" chưa đủ để kết luận file unpack tốt. Cần kiểm tra thêm con trỏ tuyệt đối và quyền từng section.

---

## 5. THỰC HÀNH: unpack thủ công từng bước

> **Snapshot VM trước** và chuyển card mạng sang Host-only. Nếu lỡ chạy quá OEP: `Ctrl+F2` ngay, rồi revert snapshot.

### Bước 0 — Chuẩn bị bản có base cố định

1. Copy `brbbot.exe` vào thư mục riêng, đặt tên `brbbot_noaslr.exe`.
2. Mở bằng CFF Explorer → *Optional Header* → *DllCharacteristics* → bỏ chọn *DLL can move*. Hoặc dùng HxD: offset `0x146`, `40 81` → `00 81`.
3. Lưu lại.

✅ **Phải thấy:** DllCharacteristics từ `8140` thành `8100`. Từ đây mọi địa chỉ khớp với báo cáo.

### Bước 1 — Tìm tail jump bằng IDA (tĩnh)

1. Mở `brbbot_noaslr.exe` trong IDA.
2. `Shift+F7` (Segments): xem `NPX0` và `UPX1`.
3. Tới `start`, bấm `Space` để về dạng text, cuộn xuống cuối stub.
4. Tìm cụm `pop rbp / pop rdi / pop rsi / pop rbx`, vòng `push 0`, rồi `jmp`.

✅ **Phải thấy:** `14001A6EC  jmp near ptr dword_140003F94`. Ghi lại: **OEP = `140003F94`**.

### Bước 2 — Chạy tới tail jump

**Cách A: IDA debugger**

1. Đặt con trỏ ở `0x14001A6EC`, bấm `F2`.
2. *Debugger → Select debugger → Local Windows debugger*.
3. `F9`, đồng ý cảnh báo. IDA dừng tại breakpoint.

**Cách B: x64dbg**

1. Mở `brbbot_noaslr.exe` bằng x64dbg. Bấm `F9` tới khi dừng ở EntryPoint `14001A4A0`.
2. `Ctrl+G` → `14001A6EC` → `F2` → `F9`.

✅ **Phải thấy:** RIP = `14001A6EC`.

> Đặt breakpoint phần mềm ở đây an toàn, vì stub không ghi đè lên chính nó: dữ liệu giải nén kết thúc ở `0x140019A22`, trước stub.

### Bước 3 — Sang OEP

1. Bấm **`F7` đúng một lần**.
2. Trong IDA: nếu OEP hiện dưới dạng dữ liệu, bấm `C` để chuyển thành code. Trong x64dbg: chuột phải → *Analysis → Analyze module*.

✅ **Phải thấy:** RIP = `140003F94`, lệnh `sub rsp, 28h` rồi `call`.

**DỪNG Ở ĐÂY. Không bấm F9.** Bấm tiếp là mã độc chạy: cài persistence và gọi C2.

### Bước 4 — Dump bằng Scylla x64

1. Giữ debugger đang dừng tại OEP. Mở **Scylla x64** (không dùng bản x32).
2. *Attach to an active process* → chọn `brbbot_noaslr.exe`.
3. Ô **OEP**: nhập `0000000140003F94`.
4. Bấm **IAT Autosearch**. Nếu Scylla hỏi dùng kết quả *Advanced*, thử cả hai và giữ kết quả khớp bảng dưới.
5. Bấm **Get Imports**.
6. Bấm **Dump** → `brbbot_dump.exe`.
7. Bấm **Fix Dump** → chọn `brbbot_dump.exe` → tạo ra `brbbot_dump_SCY.exe`.

✅ **Phải thấy:**

| Mục | Giá trị |
|---|---|
| IAT VA | `14000DFF8` (Scylla lùi 8 byte; IAT thật bắt đầu ở `14000E000`) |
| IAT Size | `3C0` |
| Số import | **115**, không có dòng *invalid* |

| DLL | Số hàm |
|---|---|
| kernel32 | 86 |
| advapi32 | 14 |
| wininet | 9 |
| ws2_32 | 5 |
| user32 | 1 |

### Bước 5 — Sửa quyền section

1. Mở `brbbot_dump_SCY.exe` bằng CFF Explorer → *Section Headers* → `UPX1`.
2. Đổi *Characteristics* từ `60000040` thành **`E0000040`**. Lưu thành `brbbot_dump_SCY_fixed.exe`.

### Bước 6 — Nghiệm thu

1. Tắt tiến trình đang debug (`Ctrl+F2`).
2. Mở `brbbot_dump_SCY_fixed.exe` bằng IDA. Entry phải là `140003F94`.
3. `Shift+F12`: phải thấy `brbconfig.tmp`, `YnJiYm90`, `Software\Microsoft\Windows\CurrentVersion\Run`.
4. *View → Open subviews → Imports*: phải thấy `HttpSendRequestA`, `CryptDecrypt`, `RegSetValueExA`.

Đủ 3 mục là đã unpack thành công.

### Cách tìm OEP khi không nhìn ra tail jump: mẹo RSP

Dựa trên việc stub `push` đầu vào thì phải `pop` lại trước khi rời đi. (Phần này suy ra từ mã stub, tôi chưa chạy thử bằng hardware breakpoint.)

1. Trong x64dbg, dừng ở `14001A4A0`, bấm `F8` **4 lần** qua 4 lệnh `push`.
2. Chuột phải RSP → *Follow in Dump*. Chọn 8 byte đầu → *Breakpoint → Hardware, Access → Qword*.
3. `F9`. Dự kiến dừng ở `14001A6D9`, ngay sau `pop rbp`.
4. Xóa hardware breakpoint, cuộn xuống vài lệnh sẽ gặp `jmp 140003F94`.

---

## 6. THỰC HÀNH: unpack tĩnh ngay trong IDA (không chạy mẫu)

Cách này an toàn nhất và giúp hiểu thuật toán.

### 6.1. Chạy script có sẵn

1. Copy `brbbot.exe` sang thư mục mới, mở bằng IDA. Script sẽ **ghi đè IDB**, không làm trên IDB đang dùng.
2. `Ctrl+Shift+W` để chụp snapshot database.
3. `Alt+F7` → chọn `C:\Users\REM\Desktop\brbbot_unpack\unpack_brbbot_ida.py`.

✅ **Phải thấy trong Output** (kết quả tôi đã chạy):

```
[1] NRV2B : 0x18A22 byte, con tro nguon dung o 0x14001A49F
[2] filter: 1313 lenh call/jmp/jcc duoc sua
[3] import: 115 ham
[4] reloc : 167 con tro
[5] OEP   : 0x140003F94  bytes=4883ec28e8f74900004883c428e952fe
[6] So ham sau unpack: 227
```

4. `G` → `1400027C0` → `F5`: thấy `WinMain` với tên API đầy đủ.

> Cách này không có tên hàm thư viện C (`strlen`, `sprintf`...) như khi mở `brbbot_unpacked.exe`. Để reverse, nên dùng `brbbot_unpacked.exe`.

### 6.2. Tự viết lại từng phần

Làm theo thứ tự, đối chiếu với đoạn asm tương ứng:

| Phần | Đọc asm ở | Ý chính |
|---|---|---|
| `bit()` | `0x14001A4C0` | Nạp 32 bit little-endian, lấy bit cao nhất trước |
| Literal | `0x14001A515` | Bit 1: chép 1 byte |
| Khoảng cách | `0x14001A52F` | Mã có độ dài thay đổi; `m == 2` nghĩa là dùng lại khoảng cách cũ |
| Kết thúc | `0x14001A557` | `xor eax, -1` cho kết quả 0 |
| Độ dài | `0x14001A563` | 2 bit; nếu bằng 0 thì đọc mã dài. Khoảng cách trên `0xD00` cộng thêm 1 |
| Filter | `0x14001A59A` | Chỉ xét `0xC400` byte đầu, byte đánh dấu là `07` |

Lõi giải nén:

```python
while True:
    while bit(): out.append(byte())            # literal
    m = 1
    while True:
        m = m*2 + bit()
        if bit(): break
    if m != 2:
        m = ((m-3) << 8) | byte()
        if m == 0xFFFFFFFF: break              # hết dữ liệu
        dist = m + 1
    l = bit()*2; l += bit()
    if l == 0:
        l = 1
        while True:
            l = l*2 + bit()
            if bit(): break
        l += 2
    l += 1 + (1 if dist > 0xD00 else 0)
    for _ in range(l): out.append(out[-dist])
```

---

## 7. Cách nhanh: sửa header + `upx -d`

1. HxD: offset `0x1F0`, `4E` → `55`. Lưu thành `brbbot_hdrfix.exe`.
2. Chạy:

```
"C:\Program Files\Various\upx.exe" -d -o brbbot_upxd.exe brbbot_hdrfix.exe
```

3. Tắt ASLR của file kết quả: offset `0x146`, `40` → `00`. Lưu thành `brbbot_unpacked.exe`.

✅ **Phải thấy:** `75776 <- 36864  48.65%  win64/pe`.

File này đẹp nhất để phân tích vì khôi phục đủ `.text`, `.rdata`, `.data`, `.pdata`, `.rsrc` gốc.

---

## 8. Bài tập tự luyện

| # | Bài | Mức |
|---|---|---|
| 1 | Không xem báo cáo, tìm tail jump và OEP chỉ bằng IDA tĩnh | Dễ |
| 2 | Làm lại mục 5 trên `brbbot.exe` **gốc** (ASLR bật). Tính OEP theo base thực tế | Vừa |
| 3 | Tìm OEP bằng mẹo RSP, không đặt breakpoint ở tail jump | Vừa |
| 4 | Tại OEP, xem `14000E000` trong cửa sổ Hex. Vì sao trước khi chạy vùng này rỗng? | Vừa |
| 5 | Giải thích vì sao `brbbot_upxd.exe` có thể lỗi còn `brbbot_unpacked.exe` thì không | Vừa |
| 6 | Tự viết `nrv2b()` không nhìn script, so với `.text` của `brbbot_unpacked.exe` | Khó |

<details>
<summary><b>Đáp án (chỉ mở sau khi đã làm)</b></summary>

1. Tail jump `0x14001A6EC`, OEP `0x140003F94`.
2. OEP = base + `0x3F94`; tail jump = base + `0x1A6EC`. Với base `0x7FF7475B0000`, OEP là `0x7FF7475B3F94`.
3. Dự kiến dừng sau `pop rbp` ở `0x14001A6D8`, rồi tới tail jump.
4. `NPX0` có raw size bằng 0. IAT chỉ được ghi ở giai đoạn 5 của stub.
5. ASLR bật nhưng thiếu relocation, nên con trỏ tuyệt đối vẫn theo base cũ (mục 4.1).
6. Đầu ra dài `0x18A22` byte. Sau bước filter, `0xC400` byte đầu phải trùng `.text`.

</details>

### Lỗi thường gặp

| Hiện tượng | Nguyên nhân | Cách xử lý |
|---|---|---|
| Địa chỉ không khớp báo cáo | ASLR còn bật | Làm lại bước 0 |
| Scylla không thấy tiến trình, hoặc báo sai kiến trúc | Dùng Scylla x32 | Dùng Scylla x64 |
| Import thiếu hoặc *invalid* | Dump trước khi stub dựng xong IAT | Dump khi RIP = OEP |
| File dump lỗi khi ghi `.data` | Thiếu cờ WRITE | Bước 5 |
| IDA không thấy resource | Mặc định không nạp `.rsrc` | Chọn *Load resources* khi mở file |

---

## 9. Sản phẩm (trong VM)

Thư mục `C:\Users\REM\Desktop\brbbot_unpack\`:

| File | Mô tả | SHA-256 |
|---|---|---|
| **`brbbot_unpacked.exe`** | **Kết quả chính**, dùng để reverse | `09f33523325d999d38ce6d9b48ec341616ec9e1070b8f9a40eb5113282167a91` |
| `brbbot_dump_SCY_fixed.exe` | Dump Scylla đã sửa IAT và quyền section | `d74f3eb27e2bc32ed6f640c020f4ae7898245fe8ff03be721a70094bfef57fa0` |
| `brbbot_dump_SCY.exe` | Dump Scylla, còn lỗi quyền section | `145e27a90bafb32bcf1abd652c09cf74aceb260ab6bdb0e3cf8868e37cef06a5` |
| `brbbot_dump.exe` | Dump thô | `b01e7b1849de263e623ce82f0b04bad20b0d88d919127c6d11f57c3aae9dc88f` |
| `brbbot_upxd.exe` | Đầu ra `upx -d`, còn lỗi ASLR | `28a7709cd8e5de8226c91b46b8ddaf502d8405a0076371570db554d1203d5cf3` |
| `brbbot_noaslr.exe` | Bản packed đã tắt ASLR, để luyện mục 5 | `7701a631c502e01b64327f6a3262d64fde34506805f17dbd968048e2a7e060c5` |
| `brbbot_hdrfix.exe` | Bản packed đã sửa `NPX0` | `a7e036dc7ca28573d34f34b200b1b13343f017ce13d9bb5a6cce4395f39c92bb` |
| `unpack_brbbot_ida.py` | Script unpack tĩnh (mục 6) | – |
| `controller.py` | Công cụ chạy tới điểm dừng và dump tự động | – |

Bản dump Scylla tự tạo có thể khác hash trong bảng; hãy so theo OEP, số import và nội dung `.text`.

---

## 10. Kết luận

1. Lớp bảo vệ duy nhất là UPX với một byte tên section bị đổi. Không thấy anti-debug hay anti-VM trong stub.
2. Quy trình thủ công: **tắt ASLR → tìm tail jump → F7 sang OEP → dump → sửa IAT → sửa quyền section**.
3. Unpack xong cần kiểm tra cả ba: import, con trỏ tuyệt đối, quyền section.

Bước tiếp theo: `brbbot_reverse_report.md`.
