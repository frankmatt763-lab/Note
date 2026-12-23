# Báo cáo Manual Unpacking — `drtg.exe` (Satana Ransomware)

**Người thực hiện:** Le Huynh
**Ngày:** 22/12/2026
**Môi trường phân tích:** VM cách ly `REMWorkstationVM` (VMware, NAT, snapshot sẵn), Windows Defender tắt real-time, IDA Pro + Scylla x86 v0.9.8 + x64dbg.
**Kết quả giao nộp:** `C:\Users\REM\Desktop\drtg_unpack\drtg_fix.exe` — file đã unpack, đã fix IAT bằng Scylla, đã kiểm chứng nạp & chạy tới OEP bình thường.

> **Cảnh báo an toàn:** `drtg.exe` là **ransomware Satana** (ghi đè MBR, mã hóa file, có C2). Toàn bộ quá trình unpack được thực hiện **trong VM cách ly**, child process luôn bị giữ ở trạng thái suspended/bị kết thúc **trước khi** payload chạy. Không có logic phá hoại nào được thực thi. **Tuyệt đối không chạy `drtg.exe` hay `drtg_fix.exe` trên máy thật.**

---

## 1. Tóm tắt (Summary)

`drtg.exe` là một mẫu đóng gói (packed) bằng **packer tùy biến tự viết** sử dụng kỹ thuật **Process Hollowing / RunPE tự tiêm (self-injection)**. Stub giải nén payload thật bằng chuỗi: *custom-Base64 → XOR → RtlDecompressBuffer (LZNT1) → XOR*, tạo một tiến trình con `drtg.exe` ở trạng thái suspended, unmap image gốc, ghi payload đã giải nén vào child rồi `NtResumeProcess`.

Payload thật là **ransomware Satana**: ghi đè Master Boot Record (MBR), mã hóa file, xóa Volume Shadow Copy, liệt kê share mạng và gửi dữ liệu nạn nhân về C2 qua HTTP POST `/add.php`.

Phương pháp unpack đã dùng: **chặn stub ngay tại lệnh `NtResumeProcess`**, đọc thông tin tiến trình con, cho child chạy **chỉ đủ để loader Windows phân giải IAT** rồi dừng ngay tại **OEP `0x00405420`**, sau đó dump + fix IAT bằng Scylla. Kết quả `drtg_fix.exe` đã được kiểm chứng là nạp được và chuyển điều khiển tới OEP đúng.

---

## 2. Thông tin mẫu

### 2.1. File gốc (đóng gói)

| Thuộc tính | Giá trị |
|---|---|
| Tên file | `drtg.exe` (trong `drtg.zip`, mật khẩu nén: `infected`) |
| Kích thước | 50.861 bytes |
| MD5 | `46bfd4f1d581d7c0121d2b19a005d3df` |
| SHA-256 | `683a09da219918258c58a7f61f7dc4161a3a7a377cf82a31b840baabfb9a4a96` |
| Kiến trúc | PE 32-bit (x86), Subsystem GUI |
| Entry Point | `0x00402510` (hàm `start`) |
| Image Base | `0x00400000` |
| Section | `.idata` / `.text` / `.data` (chỉ 3 section) |

### 2.2. Dấu hiệu "được đóng gói"

- **Import nghèo nàn & giả mạo:** chỉ import `ntdll` (vsprintf, memmove, NtYieldExecution, strchr, strncpy, _stricmp, memset), `kernel32` (GetLocalTime, OutputDebugStringA), `user32` (MessageBoxA) và một loạt **hàm OpenGL32** (glBegin, glVertex3d, glColor3d…). Hàm `sub_401310` thực sự vẽ hình bằng OpenGL — đây là **code rác/đánh lạc hướng** (anti-analysis), không liên quan hành vi thật.
- **Blob dữ liệu mã hóa ~37 KB** trong `.data` tại `0x004040F0` (entropy cao), chính là payload nén+mã hóa.
- Tên gợi ý kỹ thuật trong code: `EntryPoint`, `First_tls`, `on_tls_callback1/2/3`, `MyUnhandledExceptionFilter`, `%s-TryExcept` (gửi qua `OutputDebugStringA`).

---

## 3. Phân tích tĩnh stub đóng gói (IDA Pro)

### 3.1. Giải mã chuỗi tên API

Chuỗi API bị mã hóa, giải mã bởi `sub_402C20` (công thức `(key XOR byte) - index - 1`). Giải mã cho thấy stub phân giải động các API nhạy cảm:

```
NtAllocateVirtualMemory      ZwUnmapViewOfSection
CreateProcessInternalW       ZwWriteVirtualMemory
ZwProtectVirtualMemory       ZwSetContextThread
NtResumeProcess              FlushInstructionCache
RtlDecompressBuffer          RtlFlushSecureMemoryCache
GetModuleFileNameW           SetUnhandledExceptionFilter
```

→ Bộ API này là "chữ ký" kinh điển của **Process Hollowing / RunPE**.

### 3.2. Phân giải API động

`sub_402940` là một hàm **GetProcAddress tự viết**: duyệt Export Directory của module (theo PEB) để tìm hàm theo tên, có hỗ trợ **forwarded export** (nối `.dll`, đệ quy). `sub_402BF0` thử lần lượt trong `ntdll` (`dword_40D690`) rồi `kernel32` (`dword_40D694`).

### 3.3. Giải nén payload

Hàm `sub_401C50` + `sub_402D70` + cấu trúc config tại `0x004040C8` thực hiện:

1. Đọc blob 37.036 byte tại `0x004040F0`.
2. **XOR** từng byte với `cfg[25]`.
3. **Base64 decode** (bảng chữ chuẩn `A-Za-z0-9+/`, bảng tra dựng ở `sub_402010`).
4. **XOR** với `cfg[4]`.
5. **`RtlDecompressBuffer(COMPRESSION_FORMAT_LZNT1=2, …)`** — giải nén LZNT1.
6. **XOR** kết quả với `cfg[26]`.

Config (`0x004040C8`): ImageBase payload `0x00400000`, compressed size **26.876**, uncompressed size **35.328**.

> Tôi đã tái dựng lại chính xác thuật toán này bằng Python (gọi `RtlDecompressBuffer` của ntdll) và thu được payload PE hợp lệ — khớp 100% với ảnh dump động sau này.

### 3.4. Chống phân tích (anti-analysis)

- `sub_401280`: kiểm tra **trap flag / cờ ID** bằng `pushfd/popfd` (phát hiện single-step / CPUID).
- `sub_402470`: đếm số **debug register (Dr0–Dr3)** khác 0 của child → lưu vào `dword_40D594`.
- `__debugbreak()` (int3) đặt ngay trong `EntryPoint`.
- Giá trị `dword_40D594` **được cộng vào địa chỉ OEP** khi set context cho child → nếu có debugger đặt hardware breakpoint, OEP bị lệch và payload chạy sai. (Trong môi trường của tôi giá trị này = 4, làm EAX child = `0x405424` thay vì `0x405420` — xem mục 4.)
- Các vòng lặp đếm rỗng lớn (ví dụ `117.041.976` lần) + gọi `NtYieldExecution` để làm chậm/gây nhiễu sandbox.

### 3.5. Luồng RunPE (stub)

```
start (0x402510)
 └─ sub_402610 "EntryPoint"
     ├─ sub_401310   : vẽ OpenGL (code rác đánh lạc hướng)
     ├─ sub_401E60 "First_tls"
     │   └─ chuỗi TLS: on_tls_callback1 → on_tls_callback2 → on_tls_callback3
     │        ├─ giải nén payload (mục 3.3)
     │        └─ sub_402030:  (tại 0x402030 — trái tim RunPE)
     │             ├─ CreateProcessInternalW(drtg.exe, CREATE_SUSPENDED)   → child
     │             ├─ ZwUnmapViewOfSection(child, 0x400000)
     │             ├─ NtAllocateVirtualMemory(child, 0x400000, SizeOfImage)
     │             ├─ ZwWriteVirtualMemory  : ghi PE header + từng section
     │             ├─ xử lý relocation & quyền section (ZwProtectVirtualMemory)
     │             ├─ ZwSetContextThread    : đặt EAX(child) = OEP
     │             └─ NtResumeProcess(child)   ← lệnh `call esi` tại 0x0040242F
     └─ __debugbreak()
```

**Điểm chốt để unpack:** lệnh `call esi` tại VA **`0x0040242F`** (opcode `FF D6`) chính là `NtResumeProcess`. Ngay *trước* lệnh này, child đã được ghi đầy đủ payload nhưng **chưa chạy một lệnh nào**.

---

## 4. Quy trình Unpacking động (đã thực hiện)

Thay vì gỡ thủ công bằng x64dbg (rủi ro vì anti-debug làm lệch OEP), tôi dùng một **controller** (C#, biên dịch bằng `csc.exe`) để điều khiển stub một cách tất định, chạy hoàn toàn trong VM:

### Bước 1 — Tạo & kiểm soát tiến trình cha
- `CreateProcessW(drtg.exe, CREATE_SUSPENDED)`.
- Gán vào **Job Object** cờ `KILL_ON_JOB_CLOSE` để đảm bảo mọi tiến trình con bị diệt khi controller thoát (an toàn).

### Bước 2 — Đóng băng stub ngay tại `NtResumeProcess`
- Đọc byte tại `0x0040242F` → xác nhận `FF D6` (`call esi`).
- **Patch `EB FE`** (`jmp $` — nhảy tại chỗ vô hạn) để khi stub chạy tới đây sẽ bị **đóng băng ngay trước khi resume child**.
- `ResumeThread(parent)` → stub tự giải nén, tạo child, ghi image, set context… rồi kẹt tại `0x0040242F`.

### Bước 3 — Lấy thông tin child
- Khi EIP(parent) = `0x0040242F`, đọc `PROCESS_INFORMATION` tại `0x0040D7A8` → lấy **PID/TID** của child.
- Child đang **SUSPENDED**, image payload đã ghi đầy đủ, **IAT chưa được bind**.

### Bước 4 — Xác định & sửa OEP
- Đọc context child: EAX = **`0x00405424`** (OEP packer đặt).
- Byte tại `0x00405420` = `55 8B EC B8 …` = `push ebp; mov ebp, esp; mov eax, …` → **prologue hợp lệ**. Vậy OEP thật = **`0x00405420`**; giá trị `0x405424` bị lệch **+4** do biến anti-debug `dword_40D594` (mục 3.4).
- Dùng `SetThreadContext` sửa **EAX child = `0x00405420`** (gỡ offset lệch).

### Bước 5 — Cho child bind IAT rồi dừng tại OEP
- Lưu 2 byte gốc tại OEP, **patch `EB FE`** tại `0x00405420`.
- Resume child **đủ count về 0**. `ntdll!LdrInitializeThunk` nạp các DLL phụ thuộc và **phân giải toàn bộ IMPORT** (ghi địa chỉ API thật vào IAT), payload **không có TLS callback** (mảng callback rỗng — đã kiểm tra, nên không có mã độc chạy ở giai đoạn này), rồi nhảy tới OEP → kẹt tại `EB FE`.
- Phát hiện EIP(child) = `0x00405420` → `SuspendThread(child)`, khôi phục 2 byte gốc.

**Bằng chứng IAT đã được bind** (tại `0x00401000`):

| Thời điểm | Giá trị 8 DWORD đầu tại `0x401000` |
|---|---|
| Trước khi bind | `9A 66 00 00  D0 66 00 00 …` (RVA của Import-Name-Table) |
| Sau khi bind | `F0 2C A3 77  80 FE A2 77 …` = `0x77A32CF0`, `0x77A2FE80`, … (địa chỉ API thật trong ntdll/kernel32) |

### Bước 6 — Dump bằng Scylla
- `ScyllaDumpProcessW(pid, imagebase=0x400000, ep=0x405420)` → **`drtg_dump.exe`** (34.816 bytes).

### Bước 7 — Tìm & fix IAT bằng Scylla
- `ScyllaIatSearch` → tìm được vùng IAT (start `0x00400284`, size `0xF6C`).
- `ScyllaIatFixAutoW(iat, size, pid, drtg_dump.exe)` → dựng lại Import Directory + INT (OriginalFirstThunk) → **`drtg_fix.exe`** (37.376 bytes).

### Bước 8 — Dọn dẹp
- `TerminateProcess` cả child lẫn parent. **Không có payload ransomware nào được thực thi.**

---

## 5. Payload sau khi unpack

### 5.1. Đặc điểm PE của `drtg_fix.exe`

| Thuộc tính | Giá trị |
|---|---|
| Kích thước | 37.376 bytes |
| SHA-256 | `e4c06a0887ff5a9737d6ab037a2da308cbf5bd56695a8ed4c3e202e2607fd6f8` |
| Entry Point (OEP) | RVA `0x5420` → VA `0x00405420` |
| Image Base / SizeOfImage | `0x00400000` / `0x1C000` |
| Section | `.text`, `.data`, `.tls`, `.reloc`, + 1 section import mới của Scylla (`0x1B000`) |
| Import Directory | RVA `0x1B1EC` |
| Tổng import | **115 hàm** trên **8 DLL** |

### 5.2. Bảng Import đã phục hồi (đầy đủ, loader tự phân giải được)

| DLL | Số hàm | Hàm tiêu biểu |
|---|---|---|
| `kernel32.dll` | 71 | CreateProcessA, WriteProcessMemory, VirtualAllocEx, DeviceIoControl, CreateFileW, MapViewOfFile, CreateThread, Sleep |
| `ntdll.dll` | 19 | RtlGetNtVersionNumbers, NtQueryInformationProcess, RtlGetCurrentPeb, sprintf, memcpy |
| `advapi32.dll` | 8 | GetUserNameA, RegSetValueExW/A, RegOpenKeyExA, RegCreateKeyExA, GetCurrentHwProfileW |
| `ws2_32.dll` | 7 | WSAStartup, connect, send, gethostbyname, socket, closesocket |
| `msvcrt.dll` | 4 | malloc, free, `operator new/delete` |
| `mpr.dll` | 3 | WNetOpenEnumW, WNetEnumResourceW, WNetCloseEnum |
| `user32.dll` | 2 | MessageBoxA, wsprintfW |
| `shell32.dll` | 1 | CommandLineToArgvW |

> Đã xác nhận INT (OriginalFirstThunk) chứa **đúng tên hàm**, FirstThunk trỏ đúng IAT → bảng import hợp lệ cho loader Windows.

### 5.3. Định danh & hành vi payload: **Satana Ransomware**

Các chuỗi trích từ payload đã unpack:

- **Nhận diện:** `!satana!`, `!SATANA!`, ghi chú đòi tiền chuộc `d!satana!.txt`.
- **Ghi đè MBR (bootlocker):** `No MBR sector`, `Total sectors:%d`, `MBR written to Disk# %d`, `Try write MBR to Disk`, `Random sector written`, `Engine: Try to open drive %s`, truy cập đĩa thô qua `DeviceIoControl`.
- **Mã hóa file:** mẫu đổi tên `%s%s___%s`, `#%d End Encode %s`, dùng `CreateFileMapping/MapViewOfFile`, MD5 (`MD5Init/Update/Final` nạp động từ `advapi32`).
- **Xóa Shadow Copy:** `%s\VSSADMIN.EXE`.
- **Lan truyền / liệt kê share mạng:** `WNetOpenEnumW`, `EnumNetRes`, `NET RES FOUND: %s`.
- **C2 qua HTTP:** `POST %s HTTP/1.0`, `Host: %s`, đường dẫn `/add.php`, mẫu dữ liệu
  `id=%d&code=%d&sdata=%d.%d.%d %d %d %s %s %d&name=%s&md5=%s&dlen=%s`,
  `DnsFlushResolverCache` (dnsapi.dll), thu thập `HWID`, `E-mail`, locale, kiến trúc CPU.
- **Mốc tiến trình:** `First Phase Done`, `Two Phase Done`, `Three Phase Done … Start WatchDog`, `All Phase Done`, `THE END.`

---

## 6. Kiểm chứng "chạy bình thường" (an toàn)

Để chứng minh `drtg_fix.exe` là PE hợp lệ mà **không kích hoạt** ransomware:

1. `CreateProcessW(drtg_fix.exe, CREATE_SUSPENDED)` trong Job `KILL_ON_CLOSE`.
2. Patch `EB FE` tại OEP `0x00405420`.
3. `ResumeThread` → **loader Windows thật** map image, phân giải toàn bộ import từ bảng Scylla dựng lại, chạy tới OEP.
4. Kết quả: **EIP dừng đúng tại `0x00405420`** → loader phân giải import thành công và chuyển điều khiển tới entrypoint payload thật.
5. `TerminateProcess` ngay lập tức — **không có logic ransomware nào chạy**.

> **Kết luận kiểm chứng:** `drtg_fix.exe` nạp và chạy như một PE độc lập bình thường tới OEP. File đã unpack + fix IAT thành công.

---

## 7. Sản phẩm bàn giao (trong VM `REMWorkstationVM`)

Thư mục `C:\Users\REM\Desktop\drtg_unpack\`:

| File | Mô tả | SHA-256 |
|---|---|---|
| **`drtg_fix.exe`** | **KẾT QUẢ CUỐI** — đã unpack + fix IAT (Scylla) | `e4c06a0887ff5a9737d6ab037a2da308cbf5bd56695a8ed4c3e202e2607fd6f8` |
| `drtg_dump.exe` | Ảnh dump thô trước khi fix IAT | `13cf181d9766416bc74f368ebc260b230682089a477c936d9542454a7ab6de41` |
| `child_unpacked_image.bin` | Ảnh bộ nhớ payload (0x1B000) | `7c5b77d0a0dd3890417dcdfb2802b140c8224c44fe7f9cb19099e23d303b5725` |
| `unpacker.cs` / `unpacker.exe` | Controller unpack tất định | — |
| `verify.cs` / `verify.exe` | Công cụ kiểm chứng nạp an toàn | — |
| `unpack.log` / `verify.log` | Nhật ký từng bước | — |

> File để lại **trong VM cách ly** vì đây là ransomware còn sống. Không sao chép sang máy thật (host đang bật Defender).

---

## 8. IOC

| Loại | Giá trị |
|---|---|
| Họ mã độc | Satana Ransomware |
| SHA-256 (gốc) | `683a09da219918258c58a7f61f7dc4161a3a7a377cf82a31b840baabfb9a4a96` |
| MD5 (gốc) | `46bfd4f1d581d7c0121d2b19a005d3df` |
| Ghi chú tiền chuộc | `!satana!.txt` (và `d!satana!.txt`) |
| C2 (đường dẫn) | HTTP `POST /add.php` |
| Hành vi đĩa | Ghi đè MBR, mã hóa file (đổi tên `___`) |
| Xóa phục hồi | `vssadmin.exe` (xóa Shadow Copy) |

---

## 9. Bảng kỹ thuật tham chiếu nhanh

| Hạng mục | Giá trị |
|---|---|
| Kỹ thuật pack | Custom packer, Process Hollowing / RunPE tự tiêm |
| Giải nén | custom-Base64 → XOR → RtlDecompressBuffer (LZNT1) → XOR |
| Điểm chốt stub | `call esi` = NtResumeProcess @ `0x0040242F` (`FF D6`) |
| OEP | `0x00405420` (lệch +4 do anti-debug `dword_40D594`) |
| Công cụ dump | Scylla x86 v0.9.8 (`ScyllaDumpProcessW` + `ScyllaIatFixAutoW`) |
| IAT | start `0x00400284`, size `0xF6C`; Import Dir cuối `0x1B1EC` |
