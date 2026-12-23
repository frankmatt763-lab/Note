# Báo cáo phân tích `great.exe` — Kỹ thuật Injection & Hành vi mã độc

> Môi trường phân tích: VM cách ly `REMWorkstationVM`, IDA Pro qua `ida-remote` MCP.
> Mẫu **LÀ mã độc sống** (banking trojan họ ZeuS/Zbot). Chỉ phân tích tĩnh trong VM; **không** chạy ngoài VM, **không** copy sang host.

---

## 0. Tóm tắt điều hành (Executive Summary)

`great.exe` là một **banking trojan họ ZeuS / Zbot** (32-bit, PE không đóng gói). Mục tiêu chính là **đánh cắp thông tin tài chính/đăng nhập** bằng cách:

1. **Tự ánh xạ (map) toàn bộ ảnh của chính nó** vào các tiến trình khác — không phải shellcode rời, mà copy nguyên image đã *relocate*.
2. Lây vào tiến trình **đang chạy** bằng `CreateRemoteThread`, và lây vào tiến trình **mới sinh** bằng cách **hook `CreateProcessInternalW` + chiếm luồng (`SetThreadContext`)**.
3. Trong từng tiến trình nạn nhân, **hook inline các API** (trình duyệt: `nspr4.dll` của Firefox, `wininet` của IE) để **grab form / webinject**, trộm cookie, chứng chỉ, mật khẩu DPAPI.
4. Gửi dữ liệu về **C2 qua HTTP(S)**, nhận lại config/webinject/lệnh.

---

## 1. Thông tin mẫu

| Thuộc tính | Giá trị |
|---|---|
| Tên file | `great.exe` |
| Đường dẫn (VM) | `C:\Users\REM\Desktop\Malware\Day4\great.exe` |
| Kiến trúc | x86 (32-bit) |
| Image base | `0x00400000` |
| Image size | `0x3B000` |
| Entry point | `0x0042B055` (`start`) |
| MD5 | `45f7ab75c1cd77fbd0844acebd3af501` |
| SHA-256 | `d4f9ed4b89319068fba23adaf8d4242d2848b12bbb9aa4a907c13a0f1342868e` |
| Số hàm | 805 |
| Đóng gói? | **Không** — bảng import đầy đủ (dấu hiệu không packed) |
| Họ mã độc | **ZeuS / Zbot (banking trojan)** |

### 1.1. Bằng chứng định danh họ ZeuS (từ chuỗi & import)

| Dấu hiệu | Ý nghĩa |
|---|---|
| `nspr4.dll` (`0x4018fc`) | Hook thư viện NSS/NSPR của **Firefox** để chặn HTTPS trước khi mã hóa (form-grab) |
| `if(1==1){}` (`0x409ae0`) | Template **webinject** (chèn JS vào trang ngân hàng) |
| `0X0X0X4X4X4X4X0N0N...` (`0x402370`, `0x401fc0`) | Bảng mẫu độ dài lệnh cho **engine hook inline** |
| `F5F4D5EBD5855E904AB8DB757D320604` (`0x402500`) | Khóa/ID cấu hình botnet (RC4/MD5-style) |
| `HTTP/1.1`, `Content-Length`, `Referer`, `Authorization`, `http://` | Giao thức **C2 qua HTTP** |
| `CryptUnprotectData`, `CertOpenSystemStoreW`, `PFXExportCertStoreEx`, `CertEnumCertificatesInStore` | Trộm **chứng chỉ + bí mật DPAPI** (mật khẩu trình duyệt) |
| `CreateDesktopW`, `SwitchDesktop`, `OpenInputDesktop` | Module **hidden desktop / hVNC** |
| `aeiouy` (`0x407b98`) | Sinh chuỗi/tên ngẫu nhiên (thư mục cài đặt, mutex, DGA) |
| `CreateToolhelp32Snapshot`, `Process32First/Next` | Liệt kê tiến trình để chọn mục tiêu tiêm |

---

## 2. Bản đồ các hàm cốt lõi (injection)

| Hàm | Địa chỉ | Vai trò |
|---|---|---|
| `sub_4326C6` | `0x4326C6` | **Image mapper**: VirtualAllocEx + relocate + WriteProcessMemory (ghi nguyên ảnh của mình vào target) |
| `sub_41E68A` | `0x41E68A` | **Injector core**: kiểm tra AV, map self, duplicate handle, vá global trong bản copy |
| `sub_412C14` | `0x412C14` | **Remote-thread injector**: OpenProcess → `sub_41E68A` → `CreateRemoteThread` |
| `sub_425C93` | `0x425C93` | **Hook `CreateProcessInternalW`** → inject + thread-hijack (`SetThreadContext`) vào tiến trình con |
| `sub_432307` | `0x432307` | **Engine hook inline** (patch prologue 5/6 byte + trampoline) |
| `sub_432522` | `0x432522` | Hook helper (VirtualProtectEx + WriteProcessMemory) |
| `loc_4266E0` | `0x4266E0` | **Length-disassembler** (đo độ dài lệnh để dựng trampoline) |
| `sub_41F058` | `0x41F058` | Bootstrap chạy trong victim qua CreateRemoteThread → `sub_41EE87` |
| `sub_41F01B` | `0x41F01B` | Bootstrap khi thread-hijack → `sub_41EE87` → gọi lại OEP thật của host |
| `sub_41EE87` | `0x41EE87` | **Dispatcher init** trong từng tiến trình (cài hook/thread/COM một lần) |

### 2.1. Biến toàn cục then chốt

| Global | Địa chỉ | Ý nghĩa |
|---|---|---|
| `dword_437554` | `0x437554` | **Mốc image-base** dùng làm neo relocation (`&X + remoteBase - dword_437554` = địa chỉ X trong bản copy) |
| `dword_437540` | `0x437540` | Cờ cấu hình toàn cục (bitmask) |
| `dword_437564` | `0x437564` | Con trỏ **`CreateProcessInternalW` gốc** đã lưu trước khi hook |
| `dword_43756C` | `0x43756C` | **OEP thật của tiến trình con** (lưu để hijack rồi trả lại) |
| `off_4044F8` | `0x4044F8` | **Danh sách loại trừ AV** (21 con trỏ chuỗi) |
| `hSourceHandle`/`hHandle` | `0x43794C`/`0x437950` | Handle đồng bộ truyền vào victim |

### 2.2. Danh sách loại trừ AV (`off_4044F8`)

Mẫu **từ chối tiêm** vào tiến trình có chữ ký/version info chứa:

```
Microsoft, ESET, AVG, AntiVir, avast!, Kaspersky,
Norton, Symantec, McAfee, SafenSoft
```

→ Tránh làm sập AV và lộ diện. Việc so khớp thực hiện trong `sub_41E68A`: `sub_42E93F` lấy đường dẫn ảnh của target, `sub_42E82D` đọc version info, `sub_42CE63` so chuỗi con.

---

## 3. Kỹ thuật Injection — phân tích chi tiết

`great.exe` dùng **4 nguyên thủy kết hợp**. Hiểu được chúng là hiểu toàn bộ cơ chế lây lan.

### 3.1. Nguyên thủy #1 — "Map chính mình" vào target (`sub_4326C6`)

Đây là trái tim: thay vì tiêm shellcode, ZeuS **copy nguyên bộ ảnh PE của chính nó** (đã fix relocation) sang tiến trình đích.

```c
v3   = a1 + a1[15];          // a1 = base module mình (MZ); a1[15] = e_lfanew → v3 = PE header
nSize = v3[20];              // SizeOfImage
lpBaseAddress = VirtualAllocEx(hProcess, 0, nSize, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE);
v6 = sub_42C0D8(a1, nSize);  // tạo bản copy cục bộ của ảnh mình
// --- Áp relocation theo delta = lpBaseAddress - a1 ---
for (mỗi reloc block) {
    for (mỗi entry type HIGHLOW) {
        *(DWORD*)&v6[block.PageRVA + (entry & 0xFFF)] += (v9 - v15);  // += delta
    }
}
WriteProcessMemory(hProcess, lpBaseAddress, v6, nSize, 0);  // ghi ảnh đã relocate vào target
```

**Điểm mấu chốt:**
- `0x3000` = `MEM_COMMIT|MEM_RESERVE`, `0x40` = `PAGE_EXECUTE_READWRITE`.
- `v3[41]`/`v3[40]` = `DataDirectory[BASERELOC].Size`/`.VirtualAddress`.
- Vòng lặp relocation là **thuật toán chuẩn IMAGE_REL_BASED_HIGHLOW**: cộng delta vào mọi con trỏ tuyệt đối → ảnh chạy được ở địa chỉ mới trong victim.
- Kết quả: victim có một bản sao **thực thi được** của `great.exe` ở `lpBaseAddress`.

### 3.2. Nguyên thủy #2 — Injector core (`sub_41E68A`)

```c
// 1) Kiểm tra loại trừ AV (off_4044F8): nếu target là AV → return 0 (bỏ qua)
// 2) Map self:
lpAddress = sub_4326C6(hProcess);            // §3.1
// 3) Đưa handle đồng bộ vào victim:
DuplicateHandle(-1, hSourceHandle, hProcess, &.., DUPLICATE_SAME_ACCESS);
// 4) Vá các global BÊN TRONG bản copy (dùng neo dword_437554):
WriteProcessMemory(hProcess, &dword_437540 + lpAddress - dword_437554, &flags, 4);  // cờ
WriteProcessMemory(hProcess, &dword_437554 + lpAddress - dword_437554, &lpAddress, 4); // base mới
sub_41DDFD(...);  // ghi 2 handle (hSourceHandle, hHandle) vào bản copy
return lpAddress;
```

Công thức **`&global + lpAddress - dword_437554`** chính là cách ZeuS tính "địa chỉ của biến toàn cục X trong bản copy remote" mà không cần PE loader đầy đủ. Đây là kiểu **self-relocation không cần Reflective Loader**.

### 3.3. Nguyên thủy #3 — Tiêm vào tiến trình ĐANG CHẠY (`sub_412C14`)

```c
hProc = OpenProcess(0x47A, 0, dwProcessId);
//        0x47A = PROCESS_CREATE_THREAD | VM_OPERATION | VM_WRITE | VM_READ | QUERY_INFORMATION
remoteBase = sub_41E68A(hProc, hSourceHandle, 0);         // §3.2
CreateRemoteThread(hProc, 0, 0,
    (sub_41F058 + remoteBase - dword_437554),  // entry = địa chỉ sub_41F058 trong bản copy
    0, 0, 0);
WaitForSingleObject(hThread, 10000);  // chờ 10s rồi dọn handle
```

→ Luồng từ xa chạy **`sub_41F058`** (đã relocate) trong không gian của victim → gọi `sub_41EE87` (init, §4).

### 3.4. Nguyên thủy #4 — Lây tiến trình MỚI sinh: hook CreateProcess + thread-hijack (`sub_425C93`)

`sub_425C93` **là handler thay thế cho `CreateProcessInternalW`** (gốc lưu ở `dword_437564`). Mỗi khi hệ thống tạo tiến trình mới, ZeuS chặn lại:

```c
status = dword_437564(...);               // gọi CreateProcessInternalW gốc (con tạo ở trạng thái suspended)
if (status >= 0 && (flags & 1)) {
    remoteBase = sub_41E68A(childProc, ...);                 // map self vào con (§3.2)
    v13 = remoteBase + sub_41F01B - dword_437554;            // entry tiêm trong con
    Context.ContextFlags = CONTEXT_FULL;
    GetThreadContext(childMainThread, &Context);
    if (Context.Eip != dword_43756C) goto fail;              // xác thực OEP thật
    if (flags & 0x10) v13 ^= Context.Eax;                    // (tuỳ chọn) che giấu
    Context.Eax = v13;                                       // ÉP điểm vào = code tiêm
    SetThreadContext(childMainThread, &Context);             // THREAD HIJACK
}
```

Khi tiến trình con `ResumeThread`, nó nhảy vào **`sub_41F01B`** trước:

```c
int sub_41F01B() {
    sub_41EE87();                              // init mã độc trong con (§4)
    base = GetModuleHandleW(0);                // ảnh host thật
    verify MZ/PE;
    return (base + OptionalHeader.AddressOfEntryPoint)();  // TRẢ LẠI quyền cho host → chạy bình thường
}
```

→ Injection **trong suốt**: chương trình gốc vẫn chạy đúng, người dùng không thấy bất thường, nhưng mã độc đã nằm trong mọi tiến trình con. Đây là cơ chế **lây lan toàn hệ thống** của ZeuS.

### 3.5. Nguyên thủy #5 — Engine hook inline (`sub_432307`)

Sau khi ở trong victim, mã độc **vá prologue các API** để chặn dữ liệu. Thuật toán (splice/detour có trampoline):

```c
ReadProcessMemory(-1, func, &firstByte, 1);        // đọc byte đầu hàm
VirtualProtectEx(-1, func, 0x1E, PAGE_EXECUTE_READWRITE, &old);
// Dùng loc_4266E0 (length-disassembler) đếm đủ ≥5 (hoặc ≥6) byte lệnh nguyên vẹn:
for (len = 0; len < needed; ) len += disasm_len(func + len);
// Dựng trampoline tại lpBaseAddress:
//   [các byte lệnh gốc bị cướp]  +  jmp về (func + len)
// Vá hàm gốc:
//   nhánh 1: E9 <rel32>          (jmp tương đối 5 byte → handler)
//   nhánh 2: 68 <addr32> C3      (push imm; ret = jmp tuyệt đối 6 byte → handler)
VirtualProtectEx(-1, func, 0x1E, old, &old);       // khôi phục quyền
```

- Có xử lý trường hợp byte đầu đã là `0xE9/0xE8` (lệnh đã là jmp/call tương đối) → **relocate lại displacement** khi dời sang trampoline (`*(DWORD*)(p+1) += func - trampoline`), tránh hỏng khi hook chồng hook.
- Các chuỗi `0X0X...4X...0N...` là **bảng mô tả lớp lệnh/độ dài** cho length-disassembler.

**Các API bị hook (điển hình ZeuS):** `CreateProcessInternalW` (lây lan), `HttpSendRequestW/A` + `InternetReadFile` + `InternetCloseHandle` (IE/wininet), `PR_Read/PR_Write` trong `nspr4.dll` (Firefox), `TranslateMessage`/`GetClipboardData` (keylog/clipboard) → **form-grab trước khi TLS mã hóa**.

---

## 4. Hành vi sau tiêm — dispatcher `sub_41EE87`

Chạy **một lần cho mỗi tiến trình**. Dùng bitmask (`v6`) để mỗi subsystem chỉ cài một lần:

| Bước trong `sub_41EE87` | Hàm gọi | Hành vi |
|---|---|---|
| Kiểm tra quyền/chống chạy lại | `sub_41E1E2(14)` | gate khởi tạo |
| Spawn worker thread | `sub_42EF8E(0, sub_40D322, 0)` | luồng nền (C2/định kỳ) |
| Cài hook | `sub_415A8C` | gọi engine hook §3.5 trên các API đích |
| Hook phụ | `sub_411F6B/83/53` | nhóm hook trình duyệt |
| COM init + module | `CoInitializeEx` → `sub_4248C3`, `sub_4224B3` | hidden desktop/VNC, cert grabber |

---

## 5. Vòng đời hành vi mã độc (tổng hợp — từng bước)

> Phần ✅ = xác minh trực tiếp từ mã. Phần ⚠️ = hành vi điển hình họ ZeuS, nên **xác minh động** trong VM để chắc chắn.

1. **Thực thi & giải mã config** ✅/⚠️ — EP `0x42B055` (runtime MSVC) → hàm chính. Giải mã khối cấu hình (RC4, khóa liên quan `F5F4D5EB...`). Tạo mutex (tên ngẫu nhiên từ `aeiouy`).
2. **Chống phân tích** ✅ — kiểm tra danh sách AV (`off_4044F8`) trước khi tiêm; `SetErrorMode`; loại trừ tiến trình có chữ ký AV.
3. **Cài đặt & bền bỉ** ⚠️ — copy chính nó vào thư mục người dùng (`%APPDATA%\<rand>\`), khóa Run trong `SOFTWARE\Microsoft\...`, timestomp (`SetFileTime`), lưu file config/dữ liệu đánh cắp.
4. **Tiêm cục bộ** ✅ — tiêm vào `explorer.exe` và các tiến trình truy cập được (`sub_412C14` → map self + `CreateRemoteThread` tới `sub_41F058`).
5. **Init từng tiến trình** ✅ — `sub_41EE87` cài hook, spawn thread, COM module.
6. **Lây lan toàn hệ thống** ✅ — hook `CreateProcessInternalW` (`sub_425C93`) → **mọi tiến trình mới** đều bị tiêm + hijack entry, rồi trả quyền cho host.
7. **Đánh cắp dữ liệu** ✅(import)/⚠️(luồng) — form-grab HTTP POST trước TLS; trộm cookie (`InternetGetCookieA`), chứng chỉ + mật khẩu DPAPI (`CryptUnprotectData`, `Cert*`, `PFXExportCertStoreEx`); clipboard/keystroke; chụp màn hình (`GetDIBits`).
8. **Webinject** ⚠️ — chèn JS (`if(1==1){}`) vào trang ngân hàng để lấy thêm trường (OTP, PIN).
9. **C2 qua HTTP(S)** ✅(import)/⚠️ — `InternetConnectA` + `HttpSendRequestW` (và `WS2_32` socket thô) gửi dữ liệu (mã hóa RC4) lên C2; nhận config/webinject/lệnh.
10. **Lệnh điều khiển** ⚠️ — download&execute, update, uninstall, **hidden desktop/VNC** (`CreateDesktopW`+`SwitchDesktop`), backconnect/SOCKS.

---

## 6. IOC (Indicators of Compromise)

**Hash**
- MD5 `45f7ab75c1cd77fbd0844acebd3af501`
- SHA-256 `d4f9ed4b89319068fba23adaf8d4242d2848b12bbb9aa4a907c13a0f1342868e`

**Host**
- Mutex/tên thư mục sinh ngẫu nhiên (bộ ký tự `aeiouy`)
- Khóa registry khởi động trong `SOFTWARE\Microsoft\...` ⚠️ (xác minh động)
- Hook inline (jmp `E9`/`68..C3`) tại prologue `HttpSendRequestW`, `InternetReadFile`, `PR_Read/PR_Write` (nspr4.dll), `CreateProcessInternalW`
- Bản sao ảnh `great.exe` (RWX, kích thước `0x3B000`) trong vùng nhớ `explorer.exe` và các tiến trình khác

**Network**
- POST HTTP/1.1 tới C2 (header `Content-Length`, `Referer`, `Authorization`); payload mã hóa
- Chuỗi khóa/ID: `F5F4D5EBD5855E904AB8DB757D320604`

**Chuỗi đặc trưng (YARA hint)**
- `nspr4.dll`, `if(1==1){}`, `0X0X0X4X4X4X4X0N0N0N0N4X4X4X`, `aeiouy`

---

## 7. HƯỚNG DẪN THỰC HÀNH LẠI TRÊN IDA (từng bước)

> Mục tiêu: tự tay dựng lại chuỗi injection từ import → injector → map-self → thread-hijack → hook engine.
> Toàn bộ làm **tĩnh** trong VM. Nếu muốn chạy động, đặt breakpoint như §7.8 và luôn snapshot VM trước.

### 7.1. Chuẩn bị
1. Mở `great.exe` trong IDA (đã có `.i64`). Đợi auto-analysis xong.
2. `Options → General → bật "Line prefixes"` (hiện địa chỉ), và mở **Imports (Shift+F3)** + **Strings (Shift+F12)**.

### 7.2. Lập hồ sơ từ Imports/Strings (xác định họ)
1. Trong **Imports**, lọc nhanh nhóm "tiêm": `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `OpenProcess`, `SetThreadContext`, `VirtualProtectEx`, `ReadProcessMemory`.
2. Trong **Strings**, tìm: `nspr4.dll`, `if(1==1){}`, `0X0X0X4X...`. → Kết luận sơ bộ: **ZeuS/Zbot**.

### 7.3. Lần theo API tiêm bằng Cross-References
1. Trong Imports, chọn `CreateRemoteThread` → `Ctrl+X` (xrefs) → nhảy tới **`sub_412C14`** (`0x412C14`).
2. `F5` để decompile. Nhận diện mẫu: `OpenProcess(0x47A,…)` → gọi `sub_41E68A` → `CreateRemoteThread(entry = sub_41F058 + base - dword_437554)`.
3. Đặt tên (phím `N`): `sub_412C14` → `inject_remote_thread`.

### 7.4. Mổ injector core `sub_41E68A`
1. Double-click `sub_41E68A` → `F5`.
2. Xác định 3 giai đoạn: (a) check AV qua `off_4044F8`, (b) `sub_4326C6` = map self, (c) `WriteProcessMemory` vá `dword_437540`/`dword_437554`.
3. Nhảy vào **`off_4044F8`** (`0x4044F8`): đặt con trỏ, `Alt+B` hoặc đọc từng pointer → sẽ thấy `Microsoft/ESET/AVG/Kaspersky/...` → **danh sách loại trừ AV**. Đổi tên global: `off_4044F8` → `g_AvExcludeList`.
4. Đặt tên `dword_437554` → `g_ImageBaseAnchor`, `dword_437540` → `g_Flags`.

### 7.5. Hiểu "map self" `sub_4326C6`
1. Decompile `sub_4326C6`. Đặt type cho `a1` là con trỏ tới PE header của chính module.
2. Xác nhận: `v3[20]` = `SizeOfImage`, `v3[40]/[41]` = reloc dir. Comment (`;` hoặc `/` trong pseudocode) vòng lặp là **"apply base relocations, delta = remoteBase - localBase"**.
3. Xác nhận `VirtualAllocEx(..., 0x3000, 0x40)` = RWX commit. Đổi tên hàm → `map_self_image`.

### 7.6. Hook CreateProcess + thread-hijack `sub_425C93`
1. Imports → `SetThreadContext` → `Ctrl+X` → `sub_425C93`.
2. Decompile. Nhận ra `dword_437564(...)` được gọi **đầu tiên** = **API gốc** → suy ra đây là **hàm hook**. Đổi tên `dword_437564` → `g_pOrig_CreateProcessInternalW`.
3. Theo dõi: `GetThreadContext` → so `Context.Eip == dword_43756C` → gán `Context.Eax = remoteBase + sub_41F01B - anchor` → `SetThreadContext`. Comment: **"hijack child entry → sub_41F01B"**.
4. Mở `sub_41F01B`: thấy nó gọi `sub_41EE87` rồi `GetModuleHandleW(0) → +AddressOfEntryPoint → call` = **trả quyền cho host**. Comment rõ hai ý này.

### 7.7. Engine hook inline `sub_432307`
1. Imports → `VirtualProtectEx` → `Ctrl+X` → `sub_432307` / `sub_432522`.
2. Decompile `sub_432307`. Chú ý `loc_4266E0` được gọi lặp để cộng dồn độ dài lệnh → đây là **length-disassembler**. Đổi tên `loc_4266E0` → `insn_length`.
3. Xác định 2 nhánh vá: `E9 <rel32>` (5 byte) và `68 <addr> C3` (6 byte). Comment: **"install inline hook + build trampoline"**.
4. (Tùy chọn) Dùng `Xrefs to sub_432307` để liệt kê **mọi API bị hook** → lập bảng API đích.

### 7.8. (Tùy chọn) Xác minh ĐỘNG — breakpoint
> Luôn **snapshot VM** trước. Dùng x32dbg attach hoặc chạy có kiểm soát.

| Breakpoint | Mục đích quan sát |
|---|---|
| `bp VirtualAllocEx` | kích thước = `SizeOfImage` (0x3B000), protect = RWX |
| `bp WriteProcessMemory` (`0x43279A`) | thấy ảnh `great.exe` được ghi vào victim |
| `bp CreateRemoteThread` (`0x412C57`) | entry = địa chỉ `sub_41F058` đã relocate trong victim |
| `bp SetThreadContext` (`0x425D8A`) | `Context.Eax` = entry tiêm trong tiến trình con |
| `bp VirtualProtectEx` (`0x432356`) | lúc vá prologue API → dump 5–6 byte jmp vừa ghi |

Sau khi chứng kiến, **TerminateProcess** ngay, không để C2/webinject chạy.

### 7.9. Sản phẩm luyện tập nên đạt
- Đổi tên ≥ 8 hàm/global theo §7 → đồ thị gọi trở nên "đọc được".
- Vẽ sơ đồ: `inject_remote_thread → map_self_image → CreateRemoteThread → sub_41F058 → sub_41EE87` và nhánh `hook CreateProcess → SetThreadContext → sub_41F01B → (init) → OEP host`.
- Lập bảng API bị hook (từ xrefs `sub_432307`).

---

## 8. Kết luận

`great.exe` là **ZeuS/Zbot** điển hình. Điểm kỹ thuật injection cần nắm:

1. **Không dùng shellcode** — nó **map nguyên ảnh PE đã relocate** của chính mình (`sub_4326C6`), tự fix-up global qua neo `dword_437554`.
2. **Hai hướng lây**: chủ động (`CreateRemoteThread` vào tiến trình đang chạy) và thụ động (**hook `CreateProcessInternalW` + `SetThreadContext`** vào mọi tiến trình con), rồi **trả quyền cho host** nên hoàn toàn trong suốt.
3. **Hook inline có length-disassembler + trampoline** để chặn API trình duyệt → form-grab/webinject → đánh cắp dữ liệu ngân hàng → C2 HTTP.

Đây là kiến trúc "map-self + propagate-via-hook + userland-API-hook" kinh điển — nắm được nó là nắm được phần lớn các banking trojan cùng thời.
