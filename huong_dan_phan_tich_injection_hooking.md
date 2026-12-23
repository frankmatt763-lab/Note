# Hướng dẫn tiếp cận và trace code: Injection & API Hooking

> Dùng khi mở một mẫu lạ và nghi có injection hoặc hooking.
> Ví dụ thật lấy từ `great.exe` (ZeuS, `great_injection_report.md`) và `drtg.exe` (Satana, `drtg_unpacking_report.md`).
> Chỉ phân tích trong VM cách ly, snapshot trước khi chạy động.

**Cách dùng:** đọc phần 1 một lần để nắm khung chung. Sau đó, với mỗi mẫu, tra bảng ở phần 2 để biết đang gặp loại nào, rồi nhảy tới đúng mục và làm theo flow.

| Phần | Nội dung |
|---|---|
| [1](#1-khung-tư-duy-chung) | Khung tư duy chung |
| [2](#2-nhận-diện-đang-gặp-loại-nào) | Bảng nhận diện và cây quyết định |
| [3](#3-các-loại-injection) | 8 loại injection (I1–I8) |
| [4](#4-các-loại-api-hooking) | 5 loại hooking (H1–H5) |
| [5](#5-phân-tích-động) | Phân tích động: breakpoint, lấy payload |
| [6](#6-khi-không-thấy-api-trong-imports) | Khi không thấy API trong Imports |
| [7](#7-áp-dụng-vào-greatexe-và-drtgexe) | Áp dụng vào `great.exe` và `drtg.exe` |
| [8](#8-bảng-tra-nhanh) | Hằng số, offset, vị trí tham số |
| [9](#9-mẫu-ghi-chú-và-bài-tập) | Mẫu ghi chú, bài tập |

---

## 1. Khung tư duy chung

### 1.1. Injection luôn trả lời 5 câu hỏi

| # | Câu hỏi | Tìm ở đâu |
|---|---|---|
| 1 | **Mục tiêu** là tiến trình nào? | `CreateToolhelp32Snapshot`, `CreateProcess`, `FindWindow`, chuỗi tên tiến trình |
| 2 | **Lấy quyền** bằng cách nào? | `OpenProcess`, hoặc handle trả về từ `CreateProcess` |
| 3 | **Đặt code ở đâu**? | `VirtualAllocEx`, `NtMapViewOfSection`, ghi đè module có sẵn |
| 4 | **Đặt cái gì**? | Buffer của `WriteProcessMemory`: đường dẫn DLL, shellcode hay cả PE |
| 5 | **Kích hoạt** thế nào? | `CreateRemoteThread`, `SetThreadContext`, `QueueUserAPC`, `SetWindowsHookEx`... |

**Câu 4 và câu 5 quyết định tên của kỹ thuật.** Câu 1–3 gần như giống nhau ở mọi loại.

### 1.2. Hooking luôn trả lời 4 câu hỏi

| # | Câu hỏi | Tìm ở đâu |
|---|---|---|
| 1 | **Hook hàm nào**? | Tham số hoặc bảng truyền vào hàm cài hook |
| 2 | **Sửa ở đâu**? | Đầu hàm (inline), IAT, EAT, message hook |
| 3 | **Handler** làm gì? | Hàm thay thế: đọc, sửa hay chặn dữ liệu |
| 4 | **Gọi hàm gốc** bằng cách nào? | Trampoline hoặc con trỏ gốc đã lưu |

### 1.3. Injection và hooking thường đi cùng nhau

```
Injection (đưa code vào tiến trình khác)
   └─> Bootstrap (code chạy lần đầu trong nạn nhân)
          └─> Cài hook
                 └─> Handler  ← hành vi đánh cắp nằm ở đây
```

Injection chỉ là **phương tiện**. Đừng dừng ở `CreateRemoteThread`: hãy đi tiếp vào bootstrap và handler, vì đó mới là thứ mã độc muốn làm.

### 1.4. Flow trace chuẩn: ngược trước, xuôi sau

```
        (A) TRACE NGƯỢC                          (B) TRACE XUÔI
 handle từ đâu? ◄── [API KÍCH HOẠT] ──► địa chỉ bắt đầu là gì?
 buffer từ đâu? ◄──    (điểm neo)    ──► code đó làm gì tiếp?
```

1. **Tìm điểm neo.** Bắt đầu ở API *kích hoạt*, không phải ở `main` hay `OpenProcess`. API kích hoạt ít nơi gọi và cho biết ngay loại kỹ thuật.
2. **Trace ngược** từng tham số: handle, địa chỉ bắt đầu, buffer. Trả lời câu 1–4.
3. **Trace xuôi** từ địa chỉ bắt đầu: code nào sẽ chạy trong nạn nhân.
4. **Lên một tầng:** bấm `X` ở hàm injector để biết ai gọi nó và khi nào.

**Vì sao không đi từ `main`?** Mẫu như `great.exe` có 805 hàm. Đi từ API kích hoạt chỉ cần đọc khoảng 5–10 hàm.

### 1.5. Thao tác trace một tham số trong IDA

1. *View → Open subviews → Imports*, nhấp đúp API, bấm `X`, chọn nơi gọi.
2. `F5`. Bấm vào biến cần theo dõi: IDA tô sáng mọi chỗ dùng nó.
3. Đi **ngược lên** tới chỗ biến được gán:
   - Gán từ lời gọi hàm → vào hàm đó.
   - Là tham số của hàm hiện tại → bấm `X` ở tên hàm, xem nơi gọi truyền gì.
   - Là biến toàn cục → bấm `X`, tìm nơi **ghi** (cột Type là `w`).
4. Đổi tên (`N`) ngay khi hiểu: `hTargetProc`, `remoteBase`, `payloadBuf`. Đặt tên sớm giúp những hàm sau dễ đọc hơn nhiều.

---

## 2. Nhận diện: đang gặp loại nào?

### 2.1. Bảng tổ hợp API

| Thấy tổ hợp này | Khả năng cao là | Mục |
|---|---|---|
| `CreateRemoteThread` + địa chỉ `LoadLibraryA/W` | DLL injection kinh điển | [I1](#i1-dll-injection-kinh-điển) |
| `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` vào vùng vừa cấp | Shellcode / PE injection | [I2](#i2-shellcode--pe-injection) |
| `CreateProcess` cờ `0x4` + `NtUnmapViewOfSection` + `SetThreadContext` | Process hollowing | [I3](#i3-process-hollowing-runpe) |
| `OpenThread` + `SuspendThread` + `GetThreadContext` + `SetThreadContext` | Thread hijacking | [I4](#i4-thread-execution-hijacking) |
| `QueueUserAPC` / `NtQueueApcThread` | APC / Early Bird | [I5](#i5-apc-injection-và-early-bird) |
| `NtCreateSection` + 2 lần `NtMapViewOfSection` | Section mapping | [I6](#i6-section-mapping-injection) |
| Tự duyệt import/reloc trong bộ nhớ, không gọi `LoadLibrary` cho payload | Reflective DLL | [I7](#i7-reflective-dll-injection) |
| `SetWindowsHookEx` | Message hook | [I8](#i8-setwindowshookex) |
| `VirtualProtect` + ghi byte `E9` / `68..C3` / `FF 25` | Inline hook | [H1](#h1-inline-hook) |
| `VirtualProtect` + duyệt Import Directory | IAT hook | [H2](#h2-iat-hook) |
| Duyệt Export Directory **và ghi** vào `AddressOfFunctions` | EAT hook | [H3](#h3-eat-hook) |
| `AddVectoredExceptionHandler` + ghi `Dr0`–`Dr3` | Hook bằng hardware breakpoint | [H4](#h4-hook-bằng-hardware-breakpoint--veh) |
| Đọc lại `ntdll.dll` từ đĩa rồi ghi đè `.text` | Gỡ hook của EDR | [H5](#h5-unhooking-gỡ-hook-của-edr) |

### 2.2. Cây quyết định

```
Có thao tác lên tiến trình KHÁC?
├─ KHÔNG ─ Có sửa code hoặc bảng hàm trong chính nó?
│          ├─ Sửa byte đầu hàm API ............... H1
│          ├─ Sửa con trỏ trong IAT .............. H2
│          ├─ Sửa RVA trong bảng export .......... H3
│          └─ Dùng Dr0–Dr3 + exception ........... H4
│
└─ CÓ ──── Tiến trình đó từ đâu ra?
           ├─ TỰ TẠO, trạng thái suspended
           │   ├─ Thay image, đổi entry .......... I3 Hollowing
           │   ├─ Không thay image, dùng APC ..... I5 Early Bird
           │   └─ Không thay image, đổi context .. I4 biến thể tiến trình con
           │
           └─ ĐANG CHẠY SẴN
               ├─ Kích hoạt bằng thread mới
               │   ├─ start = LoadLibrary ........ I1
               │   └─ start = vùng nhớ đã ghi .... I2 hoặc I7
               ├─ Chiếm thread có sẵn ............ I4
               ├─ Xếp hàng APC ................... I5
               └─ Qua message hook ............... I8
```

I6 (section mapping) là một **cách ghi bộ nhớ**, có thể kết hợp với mọi cách kích hoạt ở trên.

### 2.3. Ba nhầm lẫn thường gặp

- **Có API không có nghĩa là có hành vi.** Debugger, installer và phần mềm bảo mật cũng dùng `WriteProcessMemory`. Phải thấy đủ chuỗi 5 câu hỏi mới kết luận.
- **Không có API không có nghĩa là sạch.** API có thể được phân giải động (phần 6).
- **Một mẫu có thể dùng nhiều loại.** `great.exe` dùng I2, một biến thể của I4 và H1 cùng lúc. Hãy phân loại theo từng nhánh code.

---

## 3. Các loại injection

Mỗi mục có cùng cấu trúc: **Ý tưởng → Dấu hiệu → Flow trace → Đọc code → Bẫy → Xong khi**.

---

### I1. DLL injection kinh điển

**Ý tưởng:** ép nạn nhân tự gọi `LoadLibrary("evil.dll")`. Code độc nằm trong `DllMain` của DLL trên đĩa.

**Dấu hiệu:** `GetProcAddress(kernel32, "LoadLibraryA")` rồi dùng kết quả làm điểm bắt đầu của `CreateRemoteThread`. Kích thước ghi nhỏ, cỡ độ dài một đường dẫn.

**Flow trace**

```
CreateRemoteThread (điểm neo)
 ├─ tham số 4 lpStartAddress ─► LoadLibraryA/W ? ─► xác nhận I1
 ├─ tham số 5 lpParameter ───► remoteBuf ─► WriteProcessMemory ─► tham số 3
 │                                              └─► CHUỖI ĐƯỜNG DẪN DLL ★
 └─ tham số 1 hProcess ──────► OpenProcess(pid) ─► pid ─► vòng lặp tìm tiến trình
```

1. Tới `CreateRemoteThread`, xem tham số 4. Nếu là `LoadLibrary*` thì chắc chắn là I1.
2. Theo tham số 5 về `WriteProcessMemory`, lấy nguồn dữ liệu: đó là **đường dẫn DLL**.
3. Tìm DLL đó từ đâu ra: resource (`FindResource`), tải về, hay đã có sẵn. Tìm `CreateFile` + `WriteFile` với cùng đường dẫn.
4. **Chuyển sang phân tích DLL.** Bắt đầu ở `DllMain`, nhánh `fdwReason == 1` (`DLL_PROCESS_ATTACH`).

**Đọc code**

```c
hProc = OpenProcess(0x43A, 0, pid);
buf   = VirtualAllocEx(hProc, 0, strlen(path)+1, 0x3000, 4);   // 4 = PAGE_READWRITE
WriteProcessMemory(hProc, buf, path, strlen(path)+1, 0);
CreateRemoteThread(hProc, 0, 0, pLoadLibraryA, buf, 0, 0);
```

Vùng nhớ chỉ cần quyền RW vì chứa chuỗi, không chứa code. Đây là cách phân biệt nhanh với I2 (thường RWX).

**Bẫy:** `DllMain` thường chỉ tạo thread mới rồi trả về. Phải theo tiếp hàm của thread đó.

**Xong khi:** có tên tiến trình đích, đường dẫn DLL, nguồn gốc DLL, và biết hàm làm việc thật trong DLL.

---

### I2. Shellcode / PE injection

**Ý tưởng:** ghi thẳng code vào nạn nhân rồi cho thread mới chạy ở đó. Không có DLL trên đĩa.

**Dấu hiệu:** `VirtualAllocEx` quyền `0x40` (RWX), hoặc cấp RW rồi `VirtualProtectEx` sang RX (`0x20`). Điểm bắt đầu của thread nằm trong vùng vừa cấp.

**Việc đầu tiên: xác định buffer là gì**

| Dấu hiệu ở buffer hoặc kích thước | Loại | Phân tích tiếp |
|---|---|---|
| Kích thước lấy từ PE header (`SizeOfImage`, `v[20]`) | PE đầy đủ | Tìm vòng relocation |
| Nguồn là `GetModuleHandle(0)` hoặc base của chính mẫu | **Tự map mình** (`great.exe`) | Payload chính là file đang mở |
| Vài trăm byte tới vài KB, bắt đầu `FC E8`, `E8 00 00 00 00`, `55 8B EC` | Shellcode | Trích ra, mở riêng |
| Nguồn là vòng XOR/RC4 | Đã mã hóa | Giải mã trước, xem lại bảng này |

**Flow trace**

```
CreateRemoteThread
 ├─ lpStartAddress = remoteBase + X
 │     ├─► remoteBase ─► VirtualAllocEx
 │     └─► X = offset điểm vào ─► HÀM BOOTSTRAP ★ (trace xuôi từ đây)
 ├─ WriteProcessMemory: tham số 3 = buffer ─► nguồn payload ★
 └─ hProcess ─► OpenProcess ─► cách chọn mục tiêu
```

1. Từ `lpStartAddress`, tách thành **base** và **offset**.
2. Từ buffer, xác định loại theo bảng trên.
3. Nếu là PE, tìm vòng relocation (xem đoạn code dưới).
4. Quy đổi địa chỉ bắt đầu trong nạn nhân về **địa chỉ trong IDA**, rồi mở hàm đó. Đây là bước quan trọng nhất.

   ```
   địa chỉ IDA = địa chỉ trong nạn nhân - remoteBase + imagebase trong IDA
   ```

5. Trace xuôi từ bootstrap: thường là phân giải API → tạo mutex → cài hook hoặc tạo thread.

**Đọc code: nhận ra vòng relocation**

```c
delta = remoteBase - localBase;
for (block = reloc; block->SizeOfBlock; block = next)     // từng trang
    for (i = 0; i < (SizeOfBlock - 8) / 2; i++)
        if ((entry[i] >> 12) == 3)                        // 3 = HIGHLOW (x86), 10 = DIR64 (x64)
            *(DWORD*)(img + PageRVA + (entry[i] & 0xFFF)) += delta;
```

Bốn dấu hiệu chắc chắn: trừ `8`, chia `2`, dịch phải `12`, AND `0xFFF`.

**Ví dụ `great.exe`:** `sub_4326C6` lấy `v3[20]` (= `SizeOfImage`), cấp RWX, relocate rồi ghi. Điểm vào là `sub_41F058 + remoteBase - dword_437554`, nên bootstrap là **`sub_41F058`**.

**Bẫy**
- Với kiểu tự map mình, cùng một hàm chạy ở **hai ngữ cảnh**: trong mẫu gốc và trong nạn nhân. Ghi chú rõ hàm nào chạy ở đâu.
- Biến toàn cục trong bản copy có thể khác bản gốc, vì injector vá chúng bằng các lần `WriteProcessMemory` 4 byte. Đừng bỏ qua những lần ghi nhỏ này.

**Xong khi:** biết payload là gì, đã trích hoặc định vị được nó, và đã mở đúng hàm bootstrap.

---

### I3. Process hollowing (RunPE)

**Ý tưởng:** tạo một tiến trình hợp lệ ở trạng thái dừng, thay ruột bằng PE khác, rồi cho chạy tiếp.

**Dấu hiệu:** `CreateProcess` với cờ có bit `0x4` (`CREATE_SUSPENDED`), sau đó có `SetThreadContext` và `ResumeThread`.

**Các bước chuẩn**

| Bước | API | Cần ghi lại |
|---|---|---|
| 1 | `CreateProcess(..., 0x4, ...)` | Tiến trình vỏ bọc |
| 2 | `GetThreadContext` + đọc PEB | Cách lấy ImageBase |
| 3 | `NtUnmapViewOfSection` (có thể không có) | Base cũ |
| 4 | `VirtualAllocEx(base, SizeOfImage)` | Base mới |
| 5 | `WriteProcessMemory` header, rồi vòng lặp từng section | **Buffer nguồn = payload ★** |
| 6 | Ghi lại ImageBase trong PEB | – |
| 7 | `SetThreadContext` | **Entry mới = OEP payload ★** |
| 8 | `ResumeThread` / `NtResumeProcess` | **Điểm dừng để dump** |

**Flow trace**

```
ResumeThread (điểm neo) ◄── cùng hThread ──► SetThreadContext
                                               └─► ctx.Eax (x86) / ctx.Rcx (x64)
                                                     = base + AddressOfEntryPoint ★
WriteProcessMemory trong vòng lặp NumberOfSections
   └─► buffer nguồn ─► hàm giải nén/giải mã ─► blob mã hóa ★
CreateProcess ─► tham số 1–2 ─► tên tiến trình vỏ
```

1. Bắt đầu ở `ResumeThread`, xác nhận dùng cùng handle với `SetThreadContext`.
2. Xem thanh ghi nào trong context bị ghi (bảng dưới).
3. Từ vòng ghi section, đi ngược buffer nguồn tới hàm giải mã.
4. Trích payload rồi **phân tích nó như một mẫu mới**. Hành vi thật nằm trong payload, không nằm trong stub.

**Vì sao entry nằm ở EAX/RCX?** Khi vừa tạo ở trạng thái suspended, thread chưa ở entry point mà ở `ntdll!RtlUserThreadStart`:

| Kiến trúc | Entry point | Con trỏ PEB | ImageBase trong PEB |
|---|---|---|---|
| x86 | `EAX` | `EBX` | `PEB + 0x08` |
| x64 | `RCX` | `RDX` | `PEB + 0x10` |

Nên thấy code đọc `ctx.Ebx + 8` là biết đang lấy ImageBase.

**Đọc code: vòng ghi section**

```c
nt = pe + *(DWORD*)(pe + 0x3C);
sec = nt + 0x18 + *(WORD*)(nt + 0x14);            // section header đầu tiên
for (i = 0; i < *(WORD*)(nt + 6); i++, sec += 0x28)
    WriteProcessMemory(hProc, base + sec[0x0C], pe + sec[0x14], sec[0x10], 0);
```

Ba con số để nhận ra ngay: `+ 0x3C`, `+ 6`, bước nhảy `0x28`.

**Ví dụ `drtg.exe`:** toàn bộ nằm trong `sub_402030`. Điểm dừng là `call esi` tại `0x40242F` (`NtResumeProcess`). Lúc này payload đã ghi xong và chưa chạy lệnh nào.

**Bẫy**
- Entry có thể bị chỉnh bởi anti-debug. Ở `drtg.exe` nó lệch `+4` khi phát hiện debug register. Luôn kiểm tra byte tại entry có hợp lý không.
- Nếu dump khi payload chưa chạy, IAT chưa được điền. Xem cách xử lý trong báo cáo `drtg`.
- Breakpoint đặt ở tiến trình cha không theo sang tiến trình con.

**Xong khi:** có tên vỏ bọc, thuật toán giải mã, file payload đã dump và OEP.

---

### I4. Thread execution hijacking

**Ý tưởng:** không tạo thread mới. Dừng một thread có sẵn, đổi con trỏ lệnh sang code độc, rồi cho chạy tiếp.

**Dấu hiệu:** `OpenThread` / `Thread32Next` + `SuspendThread` → `GetThreadContext` → `SetThreadContext` → `ResumeThread`. Khác I3 ở chỗ **không thay image** của nạn nhân.

**Flow trace**

```
SetThreadContext (điểm neo)
 ├─ ctx.Eip/Rip (thread đang chạy) hoặc ctx.Eax/Rcx (thread vừa tạo)
 │     └─► giá trị mới ─► remoteBase + offset ─► BOOTSTRAP ★
 ├─ giá trị CŨ được lưu ở đâu? ─► cách trả quyền về ★
 └─ hThread ─► OpenThread(tid) hoặc PROCESS_INFORMATION.hThread
```

1. Trong hàm có `SetThreadContext`, tìm **mọi phép ghi vào struct `CONTEXT`**. Nếu IDA chưa nhận ra struct, đặt kiểu biến bằng `Y` → `CONTEXT`.
2. Giá trị ghi vào là nơi code độc bắt đầu.
3. Giá trị cũ phải được lưu để trả về, nếu không nạn nhân sẽ crash. Tìm nó trong stub: `push <EIP cũ>` rồi `ret`, hoặc `jmp` về.
4. Phần payload xử lý như I2.

**Biến thể hay gặp:** kết hợp hook hàm tạo tiến trình. Mỗi tiến trình con sinh ra đều bị đổi entry trước khi chạy. Đây là cách `great.exe` lây sang tiến trình mới: `sub_425C93` đổi `Context.Eax` sang `sub_41F01B`, hàm này khởi tạo mã độc rồi nhảy về entry thật.

**Bẫy:** `ContextFlags` cho biết thanh ghi nào có hiệu lực. `0x10007` là FULL trên x86, `0x10010` chỉ có debug register (khi đó xem lại [H4](#h4-hook-bằng-hardware-breakpoint--veh)).

**Xong khi:** biết thread nào bị chiếm, code độc bắt đầu ở đâu, và cách trả quyền về.

---

### I5. APC injection và Early Bird

**Ý tưởng:** xếp một hàm vào hàng đợi APC của thread. Hàm chạy khi thread vào trạng thái chờ *alertable*.

**Dấu hiệu:** `QueueUserAPC` hoặc `NtQueueApcThread`.

| Biến thể | Cách nhận ra | Khi nào chạy |
|---|---|---|
| APC thường | Duyệt mọi thread của tiến trình đang chạy | Khi thread gọi `SleepEx`, `WaitForSingleObjectEx`... |
| **Early Bird** | `CreateProcess` suspended + `QueueUserAPC` + `ResumeThread` | Ngay khi thread chính khởi tạo, **trước entry point** |

**Flow trace**

```
QueueUserAPC (điểm neo)
 ├─ tham số 1 pfnAPC ─► LoadLibraryA ?  ─► nhánh DLL (như I1, tham số 3 là đường dẫn)
 │                   └► vùng đã ghi ?   ─► nhánh shellcode (như I2)
 ├─ tham số 2 hThread ─► OpenThread trong vòng lặp ─► APC thường
 │                    └► pi.hThread               ─► Early Bird
 └─ tham số 3 dwData ─► tham số cho payload
```

1. Xem tham số 1 để biết đi theo I1 hay I2.
2. Xem nguồn của `hThread` để phân biệt hai biến thể.
3. Phần còn lại làm như I1 hoặc I2.

**Bẫy**
- Với `NtQueueApcThread`, thứ tự tham số đổi: **`hThread` đứng đầu**, địa chỉ hàm đứng thứ hai.
- Vòng lặp xếp APC cho *tất cả* thread không phải là nhiều payload. Nó chỉ tăng xác suất có thread vào trạng thái alertable.

**Xong khi:** biết thread đích, payload, và vì sao APC chắc chắn được kích hoạt.

---

### I6. Section mapping injection

**Ý tưởng:** tạo một vùng nhớ chung, ánh xạ vào cả hai tiến trình. Ghi ở phía mình thì phía nạn nhân tự có dữ liệu, **không cần `WriteProcessMemory`**.

**Dấu hiệu:** `NtCreateSection` rồi **hai lần** `NtMapViewOfSection`: một lần với handle `-1` (chính mình), một lần với handle nạn nhân.

**Flow trace**

```
NtMapViewOfSection lần 2 (hProcess = nạn nhân) ← điểm neo
 ├─ tham số 3 *BaseAddress ─► remoteView ─► dùng ở API kích hoạt nào? ★
 ├─ tham số 1 hSection ─► NtCreateSection
 │        └─ cùng hSection ─► NtMapViewOfSection lần 1 (hProcess = -1)
 │                               └─► localView ─► memcpy / vòng giải mã ─► PAYLOAD ★
 └─ tham số 10 Win32Protect ─► 0x20 (RX) hoặc 0x40 (RWX)
```

1. Ghép hai lần map bằng **cùng `hSection`**.
2. Tìm nơi ghi vào `localView`: `memcpy`, `rep movsb` hoặc vòng giải mã. Đó là payload.
3. Tìm nơi dùng `remoteView`: `CreateRemoteThread`, `NtQueueApcThread`, `SetThreadContext`... rồi đi theo mục tương ứng.

**Bẫy:** nếu chỉ đặt breakpoint ở `WriteProcessMemory`, bạn sẽ bỏ sót hoàn toàn loại này. Payload phải lấy ở `localView`, sau khi ghi xong.

**Xong khi:** có cặp local/remote, payload, và cơ chế kích hoạt.

---

### I7. Reflective DLL injection

**Ý tưởng:** DLL tự nạp chính nó từ bộ nhớ. Một hàm loader nằm trong DLL làm thay việc của Windows, nên DLL không cần nằm trên đĩa và không xuất hiện trong danh sách module.

**Dấu hiệu:** API kích hoạt giống I2, nhưng payload là DLL có loader riêng. Có thể thấy export tên dạng `ReflectiveLoader`.

**Loader làm 5 việc theo thứ tự.** Nhận ra chuỗi này là xong phần khó nhất:

| Việc | Dấu hiệu trong code |
|---|---|
| 1. Tìm base của chính mình | `call $+5 ; pop`, rồi lùi dần để tìm `0x5A4D` (`MZ`) |
| 2. Tìm API qua PEB | `fs:[30h]` (x86) hoặc `gs:[60h]` (x64), so sánh hash tên |
| 3. Copy header và section | `+0x3C`, `+6`, bước `0x28` |
| 4. Xử lý import và relocation | `LoadLibraryA` + `GetProcAddress` trong vòng lặp; `>> 12`, `& 0xFFF` |
| 5. Gọi `DllMain` | `call (base + AddressOfEntryPoint)` với 3 tham số `(base, 1, ...)` |

**Flow trace**

```
API kích hoạt ─► start = remoteBuf + offset ─► offset trỏ vào LOADER trong DLL
                                                  └─► lệnh call cuối ─► DllMain ★
```

1. Trích DLL từ buffer (thường là PE nguyên vẹn, có `MZ`).
2. Mở DLL trong IDA, nhảy tới offset của loader.
3. **Không cần đọc hết loader.** Lướt để xác nhận 5 việc, rồi tới lệnh `call` cuối cùng.
4. Phân tích `DllMain` như DLL bình thường.

**Bẫy:** mất nhiều giờ đọc loader là lỗi phổ biến. Loader gần như giống nhau ở mọi mẫu, còn hành vi nằm trong `DllMain`.

**Xong khi:** đã trích DLL và tìm được `DllMain`.

---

### I8. `SetWindowsHookEx`

**Ý tưởng:** nhờ Windows gọi hàm của mình khi có thông điệp bàn phím, chuột, cửa sổ. Với một số loại hook, Windows **tự nạp DLL** vào các tiến trình khác. Vì vậy kỹ thuật này vừa là injection vừa là hooking.

**Flow trace**

```
SetWindowsHookEx(idHook, lpfn, hMod, dwThreadId)  ← điểm neo
 ├─ idHook ─► loại hook (bảng dưới) ─► mục đích
 ├─ lpfn ──► HÀM XỬ LÝ ★  (trace xuôi: lấy dữ liệu gì, ghi đi đâu)
 ├─ hMod ──► DLL được nạp vào tiến trình khác
 └─ dwThreadId ─► 0 = mọi thread cùng desktop; khác 0 = một thread cụ thể
```

| `idHook` | Tên | Mục đích thường gặp | Nạp DLL sang tiến trình khác |
|---|---|---|---|
| `2` | `WH_KEYBOARD` | Keylogger | Có |
| `3` | `WH_GETMESSAGE` | Injection, đọc thông điệp | Có |
| `5` | `WH_CBT` | Injection, theo dõi cửa sổ | Có |
| `13` | `WH_KEYBOARD_LL` | **Keylogger** | **Không** |
| `14` | `WH_MOUSE_LL` | Theo dõi chuột | **Không** |

1. Đọc `idHook` trước tiên. Nó cho biết đây là injection hay chỉ là keylogger.
2. Mở `lpfn`. Với `WH_KEYBOARD_LL`, `lParam` trỏ tới `KBDLLHOOKSTRUCT`, trường đầu là mã phím.
3. Theo dữ liệu tới `WriteFile`, bộ đệm toàn cục hoặc `send`.
4. Kiểm tra có vòng `GetMessage` / `DispatchMessage` để giữ hook sống.

**Bẫy:** nếu `lpfn` rất ngắn, chỉ gọi `CallNextHookEx`, thì hook chỉ dùng để nạp DLL. Hành vi thật nằm trong `DllMain`.

**Xong khi:** biết loại hook, dữ liệu thu được và nơi dữ liệu đi tới.

---

### 3.9. Các loại ít gặp hơn

| Kỹ thuật | Dấu hiệu | Trace theo |
|---|---|---|
| Module stomping | Ghi đè `.text` của DLL hợp lệ vừa nạp trong nạn nhân | I2, thay "vùng cấp mới" bằng "vùng của DLL" |
| Process doppelgänging | `CreateTransaction` + `NtCreateSection` + `RollbackTransaction` | I3, payload nằm ở `WriteFile` trong transaction |
| Process ghosting | File được đánh dấu xóa rồi mới tạo section từ nó | I3, payload nằm ở `WriteFile` |
| Extra window memory | `SetWindowLongPtr` lên cửa sổ `Shell_TrayWnd` | I6 |
| Atom bombing | `GlobalAddAtom` + APC gọi `GlobalGetAtomName` | I5, payload chia nhỏ trong các atom |
| Thread pool injection | `NtSetIoCompletion`, `NtSetInformationWorkerFactory`... | I2, kích hoạt là API của thread pool |

---

## 4. Các loại API hooking

### 4.0. Phương pháp chung cho mọi loại hook

```
[1] Tìm HÀM CÀI HOOK (installer)
        │  bấm X
        ▼
[2] Liệt kê MỌI NƠI GỌI ─► bảng {API bị hook, handler, con trỏ gốc} ★
        │
        ▼
[3] Phân tích TỪNG HANDLER ─► hành vi ★
```

**Bước 2 cho giá trị cao nhất.** Chỉ cần biết hook API nào là đã đoán được mục đích:

| Nhóm API bị hook | Mục đích |
|---|---|
| `HttpSendRequest*`, `InternetReadFile`, `PR_Write`, `PR_Read`, `EncryptMessage`, `DecryptMessage` | Trộm form, webinject: đọc dữ liệu **trước khi mã hóa / sau khi giải mã** |
| `send`, `WSASend`, `recv` | Theo dõi mạng thô |
| `CreateProcessInternalW`, `NtCreateUserProcess`, `NtResumeThread` | Lây sang tiến trình mới |
| `NtQuerySystemInformation` | Ẩn tiến trình |
| `NtQueryDirectoryFile`, `FindNextFile*` | Ẩn file |
| `NtEnumerateValueKey`, `RegEnumValue*` | Ẩn khóa registry |
| `TranslateMessage`, `GetMessage*`, `GetClipboardData` | Keylog, trộm clipboard |
| `GetTickCount`, `IsDebuggerPresent`, `Sleep` | Chống phân tích |
| `AmsiScanBuffer`, `EtwEventWrite` | Tắt giám sát của Windows |

**Khuôn đọc handler.** Xác định vị trí lời gọi hàm gốc trước, rồi chia handler làm hai nửa:

```c
int Handler(args) {
    /* TRƯỚC khi gọi gốc: đọc / sửa / chặn DỮ LIỆU ĐI RA  (ví dụ: nội dung POST) */
    ret = pOriginal(args);
    /* SAU khi gọi gốc:   đọc / sửa DỮ LIỆU TRẢ VỀ        (ví dụ: HTML, danh sách tiến trình) */
    return ret;
}
```

| Thấy gì | Kết luận |
|---|---|
| Copy tham số ở nửa trước, rồi gọi gốc bình thường | Đánh cắp |
| Sửa buffer ở nửa sau | Webinject hoặc ẩn dấu vết |
| Bỏ qua phần tử trong danh sách trả về | Rootkit ẩn đối tượng |
| Có nhánh không gọi gốc | Chặn chức năng |

---

### H1. Inline hook

**Ý tưởng:** ghi đè vài byte đầu của API bằng lệnh nhảy tới handler. Các byte bị ghi đè được chuyển sang *trampoline* để còn gọi được hàm gốc.

```
API gốc:     [E9 → handler] [phần còn lại của API]
                  │                  ▲
Handler:     xử lý ─► gọi trampoline │
Trampoline:  [các byte gốc] [jmp ────┘]
```

**Các dạng lệnh nhảy cần thuộc**

| Byte | Lệnh | Độ dài |
|---|---|---|
| `E9 rel32` | `jmp` tương đối | 5 |
| `68 addr32 C3` | `push` ; `ret` (x86) | 6 |
| `FF 25 00000000` + 8 byte địa chỉ | `jmp [rip+0]` (x64) | 14 |
| `48 B8 addr64 FF E0` | `mov rax, imm64` ; `jmp rax` (x64) | 12 |
| `EB F9` ở đầu hàm, `E9` ở 5 byte phía trước | Kiểu hot-patch (x86) | 2 + 5 |

**Flow trace**

```
VirtualProtect / VirtualProtectEx (điểm neo)
 └─► trong hàm đó có ghi 0xE9 / 0x68 / 0x25FF ?  ─► INSTALLER
        ├─ công thức rel32 = đích - (nguồn + 5)
        │        ├─► đích  = tham số HANDLER ★
        │        └─► nguồn = tham số API BỊ HOOK ★
        ├─ vòng cộng dồn tới >= 5 ─► length-disassembler (bỏ qua, đừng đọc sâu)
        └─ giá trị trả về / tham số out ─► con trỏ HÀM GỐC (trampoline) ★
 Bấm X ở installer ─► mọi nơi cài hook ─► lập bảng
```

1. Trong Imports, `X` ở `VirtualProtect` và `VirtualProtectEx`.
2. Tìm hàm có hằng `0xE9` (có thể hiện thành số âm `-23`; bấm `H` để đổi cơ số).
3. Xác định vai trò từng tham số bằng công thức `rel32`. Đặt tên và kiểu:

   ```c
   int install_hook(void *target, void *handler, void **ppOriginal);
   ```

4. `X` vào installer:
   - **Nhiều lời gọi rời** → đọc tham số từng nơi.
   - **Một lời gọi trong vòng lặp** → tham số lấy từ một **bảng**. Tới bảng đó, tạo struct và ép kiểu thành mảng.

     ```c
     struct HOOK_ENTRY { void *target; void *handler; void *original; int size; };
     ```

     Thứ tự và số trường khác nhau tùy mẫu. Suy ra từ offset và bước nhảy của vòng lặp.
5. `target` thường được điền lúc chạy bằng `GetProcAddress`. Bấm `X` vào ô bảng, tìm nơi ghi để biết tên API.
6. Phân tích từng handler theo khuôn 4.0.

**Ví dụ `great.exe`:** `sub_432307` là installer, có cả hai dạng `E9` và `68..C3`. `loc_4266E0` là length-disassembler. `X` vào `sub_432307` là cách lấy danh sách API bị hook.

**Bẫy**
- Đừng đọc length-disassembler. Chỉ cần biết nó trả về độ dài lệnh.
- Hook có thể chỉ được cài ở một số tiến trình. Kiểm tra điều kiện trước lời gọi installer, ví dụ so tên module `nspr4.dll`.

**Xong khi:** có bảng đầy đủ API → handler → hành vi.

---

### H2. IAT hook

**Ý tưởng:** không sửa code. Đổi con trỏ API trong Import Address Table của một module.

**Dấu hiệu:** duyệt PE header tới Import Directory (`NT + 0x80` trên x86, `NT + 0x90` trên x64), so sánh, rồi ghi **đúng một con trỏ**.

**Flow trace**

```
VirtualProtect với size = 4 (x86) / 8 (x64)  ← điểm neo
 └─► *thunk = newFunc
        ├─ newFunc ─► HANDLER ★
        ├─ giá trị cũ ─► biến lưu HÀM GỐC ★
        └─ điều kiện so sánh trước đó
              ├─ strcmp(tên hàm) ─────► tên API ★
              └─ *thunk == oldFunc ───► oldFunc ─► GetProcAddress ─► tên API ★
 Vòng ngoài: duyệt module nào? ─► phạm vi hook
```

**Đọc code**

```c
imp = base + *(DWORD*)(nt + 0x80);                 // Import Directory (x86)
for (; imp->Name; imp++)                           // bước 0x14 = 20 byte
    for (thunk = base + imp->FirstThunk; *thunk; thunk++)
        if (*thunk == oldFunc) { VirtualProtect(...); *thunk = newFunc; }
```

Dấu hiệu nhận ra: bước nhảy **`0x14`**, offset `+0x0C` (Name) và `+0x10` (FirstThunk).

**Phân biệt với loader thủ công (I7):** cả hai đều duyệt import. Loader ghi **mọi** thunk bằng kết quả `GetProcAddress`; IAT hook chỉ ghi thunk **khớp điều kiện** và ghi bằng hàm của mình.

**Bẫy:** IAT hook không bắt được lời gọi lấy bằng `GetProcAddress`. Vì vậy mẫu thường hook thêm `GetProcAddress` hoặc `LoadLibrary`. Hãy kiểm tra.

**Xong khi:** có bảng API → handler và danh sách module bị ảnh hưởng.

---

### H3. EAT hook

**Ý tưởng:** đổi địa chỉ hàm trong bảng export của DLL. Mọi `GetProcAddress` **sau đó** nhận địa chỉ giả.

**Dấu hiệu:** duyệt Export Directory (`NT + 0x78` trên x86, `NT + 0x88` trên x64), rồi **ghi** vào mảng `AddressOfFunctions` (offset `+0x1C`).

**Flow trace**

```
Duyệt export ─► có lệnh GHI vào AddressOfFunctions[i] không?
 ├─ KHÔNG ─► chỉ là GetProcAddress tự viết (rất phổ biến, xem phần 6)
 └─ CÓ ───► giá trị ghi = handler - base của DLL (RVA) ─► HANDLER ★
            tên hoặc hash so sánh ─► API BỊ HOOK ★
```

**Bẫy:** đa số code duyệt export chỉ để **đọc**. Phải thấy lệnh ghi mới kết luận là EAT hook. Trên x64, RVA chỉ có 32 bit nên giá trị ghi thường trỏ tới một đoạn nhảy trung gian gần DLL, không trỏ thẳng tới handler.

---

### H4. Hook bằng hardware breakpoint + VEH

**Ý tưởng:** đặt địa chỉ API vào `Dr0`–`Dr3`. Khi API chạy, CPU phát sinh exception và handler đăng ký trước sẽ xử lý. Không sửa byte nào nên quét toàn vẹn code không thấy.

**Flow trace**

```
AddVectoredExceptionHandler (điểm neo 1) ─► tham số 2 = HÀM XỬ LÝ ★
     └─ kiểm tra ExceptionCode == 0x80000004 (SINGLE_STEP)
     └─ so ExceptionAddress / Rip với địa chỉ API ─► API BỊ HOOK ★
     └─ sửa ContextRecord->Rip, Rax, Rsp ─► hành vi ★
SetThreadContext với ContextFlags = DEBUG_REGISTERS (điểm neo 2)
     └─ Dr0..Dr3 ─► danh sách API;  Dr7 ─► bật/tắt
```

1. Mở handler, lọc theo `0x80000004`.
2. Lấy danh sách API từ giá trị ghi vào `Dr0`–`Dr3`.
3. Xem handler sửa gì: đổi `Rip` để bỏ qua hàm, hoặc đổi `Rax` để giả kết quả.

Trường hợp hay gặp: hook `AmsiScanBuffer` hoặc `EtwEventWrite` để tắt giám sát.

**Bẫy:** chính debugger cũng dùng `Dr0`–`Dr3`, nên hardware breakpoint của bạn có thể xung đột với mẫu. Dùng software breakpoint khi phân tích loại này.

---

### H5. Unhooking: gỡ hook của EDR

**Đây là hướng ngược lại:** mã độc khôi phục `ntdll` về bản sạch để phần mềm bảo mật không thấy lời gọi.

**Dấu hiệu:** mở `C:\Windows\System32\ntdll.dll` hoặc `\KnownDlls\ntdll.dll`, tìm section `.text`, `VirtualProtect`, rồi copy **cả section** đè lên `ntdll` trong bộ nhớ.

| | Inline hook (H1) | Unhooking (H5) |
|---|---|---|
| Lượng ghi | 5–14 byte | Cả section `.text` |
| Nguồn dữ liệu | Byte tự tạo (`E9`...) | File `ntdll.dll` sạch |
| Đích | API cụ thể | `ntdll` của chính mình |

**Flow trace:** từ lần ghi vào `ntdll`, xác nhận nguồn là file sạch, đổi tên hàm thành `unhook_ntdll`, rồi **đi tiếp**. Injection thật thường nằm ngay sau đó.

---

## 5. Phân tích động

### 5.1. Nguyên tắc

- Phân tích tĩnh trước để biết đặt breakpoint ở đâu. Chạy mù rất dễ để mẫu chạy hết.
- Snapshot VM, mạng Host-only hoặc giả lập (FakeNet, INetSim).
- **Dừng ở API kích hoạt, trước khi nó chạy.** Lúc đó payload đã sẵn sàng nhưng chưa hoạt động.

### 5.2. Breakpoint theo từng loại

| Loại | Breakpoint | Lấy gì khi dừng |
|---|---|---|
| I1 | `CreateRemoteThread` | Tham số 4 (`LoadLibrary`), đường dẫn DLL trong buffer |
| I2, I7 | `WriteProcessMemory` | Tham số 3 (buffer), tham số 4 (kích thước) → dump |
| I3 | `WriteProcessMemory`, `SetThreadContext`, `ResumeThread` | Payload; EAX/RCX trong context |
| I4 | `SetThreadContext` | EIP/RIP mới |
| I5 | `QueueUserAPC`, `NtQueueApcThread` | Địa chỉ hàm APC |
| I6 | `NtMapViewOfSection` | Hai base; dump view cục bộ ở lần kích hoạt |
| I8 | `SetWindowsHookExA/W` | `idHook`, `lpfn` |
| H1, H2 | `VirtualProtect`, `VirtualProtectEx` | API bị sửa; dump byte trước và sau |
| H4 | `AddVectoredExceptionHandler` | Địa chỉ handler |

Nếu mẫu gọi thẳng native API, đặt ở tầng `ntdll`: `NtWriteVirtualMemory`, `NtCreateThreadEx`, `NtSetContextThread`, `NtResumeThread`, `NtProtectVirtualMemory`. Đặt ở `ntdll` bắt được cả hai trường hợp, trừ khi mẫu dùng syscall trực tiếp.

### 5.3. Trích payload trong x64dbg

1. Dừng ở đầu `WriteProcessMemory`, đọc tham số 3 và 4 (vị trí ở mục 8.3).
2. Chuột phải tham số 3 → *Follow in Dump*. Kiểm tra có `4D 5A` (`MZ`) không.
3. Bôi đen đúng số byte ở tham số 4 → chuột phải → *Binary → Save to a file*.
4. Với hollowing, dữ liệu được ghi nhiều lần. Nên tìm **buffer nguồn chứa cả PE** trước vòng lặp và lưu một lần.

### 5.4. Theo code sang tiến trình khác

Breakpoint không tự theo sang nạn nhân. Cách làm đã dùng cho `drtg.exe`:

1. Dừng ở API kích hoạt.
2. Ghi lại 2 byte tại điểm bắt đầu trong nạn nhân, rồi vá thành **`EB FE`** (nhảy tại chỗ).
3. Cho API kích hoạt chạy. Thread mới sẽ quay vòng ở đó.
4. Mở debugger thứ hai, *Attach* vào nạn nhân, tạm dừng.
5. Tới địa chỉ đó, trả lại 2 byte gốc, đặt breakpoint và trace tiếp.

### 5.5. Kiểm tra kết quả bằng công cụ

`hollows_hunter64` có sẵn trên Desktop của VM. Nó quét các tiến trình và báo PE lạ trong bộ nhớ, code bị vá (inline hook), và IAT hook nếu bật tùy chọn. Dùng để **đối chiếu** với kết luận từ IDA, không thay cho việc đọc code.

Trong Process Hacker, tab *Memory* của nạn nhân: vùng `Private` có quyền `RWX` hoặc `RX` mà không gắn với file nào là vùng đáng nghi.

---

## 6. Khi không thấy API trong Imports

Đi theo thứ tự:

| Tình huống | Dấu hiệu | Cách xử lý |
|---|---|---|
| Mẫu bị pack | Ít import, entropy cao | Unpack trước, đừng phân tích stub |
| Tên API dạng chuỗi | Có `GetProcAddress` | `X` vào `GetProcAddress`, đổi tên biến toàn cục nhận kết quả |
| Chuỗi bị mã hóa | Hàm giải mã được gọi rất nhiều lần, ngay trước `GetProcAddress` | Hiểu hàm giải mã, giải hết bằng IDAPython |
| API hashing | `fs:[30h]` / `gs:[60h]`, vòng `ror` / `xor` / `imul`, so với hằng 32 bit | Tái tạo thuật toán hash, dò với danh sách export |
| Syscall trực tiếp | `mov r10, rcx` ; `mov eax, imm` ; `syscall` | Số syscall tùy phiên bản Windows; tra đúng build của VM |

**Mẹo:** nhiều mẫu gom toàn bộ con trỏ API vào một khối biến toàn cục, do một hàm khởi tạo điền. Tìm được hàm đó và đổi tên hết biến là đã xong nửa công việc. Sau đó dùng `X` trên các biến này như dùng Imports.

`drtg.exe` thuộc loại chuỗi bị mã hóa: `sub_402C20` giải mã tên, `sub_402940` là `GetProcAddress` tự viết. Tên giải ra (`ZwUnmapViewOfSection`, `ZwSetContextThread`, `NtResumeProcess`) cho biết ngay là I3.

---

## 7. Áp dụng vào `great.exe` và `drtg.exe`

### 7.1. `great.exe`: hai điểm neo, hai nhánh

```
Nhánh A: tiến trình đang chạy (I2)
  CreateRemoteThread ─X─► sub_412C14
     ├─ ngược: OpenProcess(0x47A)
     ├─ ngược: sub_41E68A ─► sub_4326C6 (map chính mình, vòng relocation)
     └─ xuôi:  sub_41F058 ─► sub_41EE87 ─► sub_415A8C (cài hook)

Nhánh B: tiến trình mới (H1 + biến thể I4)
  SetThreadContext ─X─► sub_425C93 (đây là một HANDLER, vì nó gọi con trỏ gốc dword_437564)
     ├─ ngược: ai cài handler này? ─► X vào sub_425C93 ─► installer sub_432307
     └─ xuôi:  sub_41F01B ─► sub_41EE87 ─► entry thật của chương trình

Hai nhánh gặp nhau ở sub_41EE87  ← nên phân tích kỹ nhất
```

**Bài học:** khi hai cách tiêm khác nhau dẫn về cùng một hàm, hàm đó là trung tâm của mã độc.

### 7.2. Hai điểm nên kiểm lại trong báo cáo `great`

Khi áp dụng khung này, mình thấy hai kết luận trong `great_injection_report.md` không khớp với chính đoạn code trích ở mục 3.4. Lúc viết tài liệu này VM không kết nối được, nên **mình chưa xác minh lại trên IDA**.

| Báo cáo ghi | Vì sao đáng ngờ | Giả thuyết |
|---|---|---|
| `dword_437564` là `CreateProcessInternalW` | Code kiểm tra `status >= 0`. Đó là cách kiểm tra `NTSTATUS`; `CreateProcessInternalW` trả về `BOOL` | Có thể là một hàm `Nt*`, ví dụ `NtCreateUserProcess` |
| `dword_43756C` là OEP của tiến trình con | Code so nó với `Context.Eip`. Ở thread vừa tạo, EIP nằm ở `RtlUserThreadStart`, còn entry nằm ở `EAX` | Có thể là địa chỉ `ntdll!RtlUserThreadStart` |

**Cách kiểm lại (5 phút):** `G` → `437564`, bấm `X`, tìm nơi **ghi** vào biến. Lần theo giá trị tới `GetProcAddress` hoặc hàm phân giải API để xem tên thật. Làm tương tự với `43756C`.

Ngoài ra, mục 7.1 của báo cáo ghi Imports là `Shift+F3`. Trong IDA phím đó mở cửa sổ **Functions**; Imports nằm ở *View → Open subviews*.

### 7.3. `drtg.exe`: hollowing sau lớp giải mã

```
Imports nghèo ─► phần 6 ─► sub_402C20 giải mã tên API ─► nhận ra I3
   └─► sub_402030
          ├─ neo:   call esi @ 0x40242F (NtResumeProcess)
          ├─ ngược: ZwWriteVirtualMemory ─► payload ─► sub_401C50 (giải nén)
          └─ xuôi:  dump payload ─► phân tích như mẫu mới (Satana)
```

---

## 8. Bảng tra nhanh

### 8.1. Hằng số

| Giá trị | Nghĩa |
|---|---|
| `0x3000` | `MEM_COMMIT \| MEM_RESERVE` |
| `0x04` / `0x20` / `0x40` | RW / RX / **RWX** |
| `0x4` (cờ `CreateProcess`) | `CREATE_SUSPENDED` |
| `0x08000000` | `CREATE_NO_WINDOW` |
| `0x1F0FFF`, `0x1FFFFF` | `PROCESS_ALL_ACCESS` |
| `0x10007` / `0x10010` | CONTEXT x86: FULL / DEBUG_REGISTERS |
| `0x10000B` / `0x100010` | CONTEXT x64: FULL / DEBUG_REGISTERS |
| `0x5A4D` / `0x4550` | `MZ` / `PE` |
| `-1` làm handle | Tiến trình hiện tại |

Quyền `OpenProcess` là tổng các bit: `0x2` tạo thread, `0x8` thao tác bộ nhớ, `0x10` đọc, `0x20` ghi, `0x40` nhân bản handle, `0x400` truy vấn. Ví dụ `0x47A` ở `great.exe` gồm đủ cả sáu.

### 8.2. Offset PE (tính từ NT header, chữ ký `PE`)

| Trường | x86 | x64 |
|---|---|---|
| Từ `MZ` tới NT header | `[+0x3C]` | `[+0x3C]` |
| NumberOfSections | `+0x06` | `+0x06` |
| SizeOfOptionalHeader | `+0x14` | `+0x14` |
| AddressOfEntryPoint | `+0x28` | `+0x28` |
| ImageBase | `+0x34` | `+0x30` |
| SizeOfImage | `+0x50` | `+0x50` |
| SizeOfHeaders | `+0x54` | `+0x54` |
| Export Directory | `+0x78` | `+0x88` |
| Import Directory | `+0x80` | `+0x90` |
| Relocation Directory | `+0xA0` | `+0xB0` |

Khi IDA hiện dạng mảng DWORD, chia offset cho 4: `v3[20]` = `0x50` = SizeOfImage, `v3[40]` = `0xA0` = Relocation.

**CONTEXT:** x86 có `Ebx +0xA4`, `Eax +0xB0`, `Eip +0xB8`, `Esp +0xC4`. x64 có `Rcx +0x80`, `Rdx +0x88`, `Rsp +0x98`, `Rip +0xF8`.

### 8.3. Vị trí tham số khi dừng ở lệnh đầu tiên của API

| Tham số | x86 | x64 |
|---|---|---|
| 1 | `[esp+4]` | `RCX` |
| 2 | `[esp+8]` | `RDX` |
| 3 | `[esp+0Ch]` | `R8` |
| 4 | `[esp+10h]` | `R9` |
| 5 | `[esp+14h]` | `[rsp+28h]` |
| 6 | `[esp+18h]` | `[rsp+30h]` |

### 8.4. Thứ tự tham số các API chính

| API | Tham số (đậm = cần xem) |
|---|---|
| `VirtualAllocEx` | hProcess, addr, **size**, type, **protect** |
| `WriteProcessMemory` | **hProcess**, **remoteAddr**, **buffer**, **size**, out |
| `CreateRemoteThread` | hProcess, attr, stack, **start**, **param**, flags, out |
| `NtCreateThreadEx` | out, access, attr, **hProcess**, **start**, **param**, flags... |
| `QueueUserAPC` | **pfnAPC**, **hThread**, data |
| `NtQueueApcThread` | **hThread**, **pfnAPC**, arg1, arg2, arg3 |
| `SetThreadContext` | hThread, **pContext** |
| `NtMapViewOfSection` | **hSection**, **hProcess**, **pBase**, zeroBits, commit, offset, pSize, inherit, type, **protect** |
| `SetWindowsHookEx` | **idHook**, **lpfn**, hMod, threadId |

### 8.5. MITRE ATT&CK

| Mục | ID |
|---|---|
| I1, I7 | T1055.001 DLL Injection |
| I2 | T1055.002 Portable Executable Injection |
| I3 | T1055.012 Process Hollowing |
| I4 | T1055.003 Thread Execution Hijacking |
| I5 | T1055.004 Asynchronous Procedure Call |
| Doppelgänging / Extra window memory | T1055.013 / T1055.011 |
| Hook để trộm dữ liệu nhập | T1056.004 Credential API Hooking |
| Keylogger (I8) | T1056.001 Keylogging |
| H5 | T1562.001 Disable or Modify Tools |

I6 không có mã con riêng, thường ghi chung là T1055.

---

## 9. Mẫu ghi chú và bài tập

### 9.1. Mẫu ghi chú: điền xong là có khung báo cáo

```
INJECTION #__                              Loại: I__
  Điểm neo   : API ________  tại 0x________  trong hàm ________
  Mục tiêu   : ________________  (cách chọn: ____________)
  Quyền      : OpenProcess(0x____) / CreateProcess cờ 0x____
  Vùng nhớ   : size ______  protect ______
  Payload    : [ ] đường dẫn DLL  [ ] shellcode  [ ] PE  [ ] chính nó
  Nguồn      : ________________  (giải mã: ____________)
  Kích hoạt  : start = ________  → hàm trong IDA: 0x________
  Bootstrap  : ________________
  Ai gọi     : ________________  khi nào: ____________

HOOK #__                                   Loại: H__
  Installer  : 0x________
  Phạm vi    : tiến trình/module nào ____________
  | API bị hook | Handler | Con trỏ gốc | Trước khi gọi gốc | Sau khi gọi gốc |
```

### 9.2. Danh sách kiểm tra

- [ ] Đã unpack nếu cần
- [ ] Đã xác định loại bằng tổ hợp API, không chỉ một API
- [ ] Trả lời đủ 5 câu injection hoặc 4 câu hooking
- [ ] Đã quy đổi địa chỉ bắt đầu về đúng hàm trong IDA
- [ ] Đã đọc bootstrap và handler, không dừng ở API kích hoạt
- [ ] Phân biệt rõ điều đọc được từ code và điều suy đoán theo họ mã độc

### 9.3. Bài tập

| # | Bài | Mẫu |
|---|---|---|
| 1 | Kiểm lại hai điểm ở mục 7.2, ghi tên API thật | `great.exe` |
| 2 | `X` vào `sub_432307`, lập bảng API → handler | `great.exe` |
| 3 | Chọn một handler, chia làm hai nửa trước/sau lời gọi gốc | `great.exe` |
| 4 | Trong `sub_402030`, tìm vòng ghi section theo dấu hiệu `0x28` | `drtg.exe` |
| 5 | Phân loại các đoạn sau |  |

```
(a) CreateProcessA(..., 0x4, ...) → VirtualAllocEx → WriteProcessMemory
    → QueueUserAPC(remote, pi.hThread, 0) → ResumeThread

(b) OpenProcess → VirtualAllocEx(..., 4) → WriteProcessMemory
    → CreateRemoteThread(h, 0, 0, dword_40A010, remote, 0, 0)

(c) VirtualProtect(p, 4, 0x40, &old); dword_40B0 = *p; *p = sub_401500;
    VirtualProtect(p, 4, old, &old)

(d) SetWindowsHookExA(13, sub_401200, hInst, 0) → GetMessageA → DispatchMessageA
```

<details>
<summary><b>Đáp án bài 5</b></summary>

- **(a)** I5, Early Bird: tiến trình suspended, dùng APC, không thay image.
- **(b)** Nhiều khả năng I1: vùng nhớ chỉ RW nên không chứa code. Cần kiểm tra `dword_40A010` có phải `LoadLibrary` không.
- **(c)** H2: ghi đúng một con trỏ và lưu giá trị cũ. `sub_401500` là handler, `dword_40B0` là hàm gốc. Cần xem `p` có nằm trong IAT không.
- **(d)** Keylogger `WH_KEYBOARD_LL`. Loại này **không** nạp DLL vào tiến trình khác, nên không phải injection.

</details>

---

## 10. Tóm tắt một trang

1. **Bắt đầu từ API kích hoạt**, không từ `main`.
2. **Trace ngược** để biết mục tiêu và payload. **Trace xuôi** để biết hành vi.
3. **Quy đổi địa chỉ** trong nạn nhân về hàm trong IDA, rồi đọc tiếp ở đó.
4. Với hook, `X` vào **installer** để lấy danh sách API trước, đọc handler sau.
5. Bỏ qua phần khuôn mẫu: loader, relocation, length-disassembler. Nhận ra rồi đi tiếp.
6. **Bootstrap và handler** là nơi chứa hành vi thật.
