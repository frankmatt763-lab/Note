# Note điều tra chuỗi tấn công AD trên Splunk (XmlWinEventLog)

> Bộ SPL tham khảo khi hunt một chain tấn công Active Directory.
> Tất cả query dưới đây viết cho log Windows dạng **XML** (`sourcetype=XmlWinEventLog`),
> đẩy từ DC qua Splunk Universal Forwarder. Chỉnh `index`, tên DC, dải IP cho khớp môi trường.

---

## 0. Quy ước & lưu ý cú pháp QUAN TRỌNG

Khi log ở dạng XML, field không tự tách sẵn — phải rút bằng `rex field=_raw`. Hai điểm hay vấp:

1. **EventID của kênh Security** (4624, 4662, 4768, 4769, 4688...) KHÔNG có attribute
   → match literal được: `"<EventID>4769</EventID>"`.

2. **EventID của kênh System/Application** (7045, 7036, 7040...) CÓ attribute `Qualifiers`
   → literal `"<EventID>7045</EventID>"` sẽ **ra 0 kết quả**. Phải dùng regex:
   ```
   | rex field=_raw "<EventID[^>]*>(?<EventCode>\d+)</EventID>"
   | search EventCode=7045
   ```

3. Rút một field bất kỳ trong EventData:
   ```
   | rex field=_raw "<Data Name='TênField'>(?<TênField>[^<]+)"
   ```

4. Giá trị encryption type trong ticket Kerberos:
   - `0x17` = RC4  (yếu — dấu hiệu roasting / downgrade)
   - `0x12` = AES256, `0x11` = AES128 (bình thường)
   Field này đôi khi chứa nhiều giá trị → lọc bằng `stats`/`search` chứ đừng so sánh `=` cứng.

### Query tiện ích: đếm nhanh các EventID liên quan trong khung thời gian
```spl
index=* sourcetype=XmlWinEventLog
| rex field=_raw "<EventID[^>]*>(?<EventCode>\d+)</EventID>"
| search EventCode IN (4624,4662,4672,4688,4768,4769,7045,7036)
| stats count by EventCode
```

### Query tiện ích: những index/sourcetype/host nào đang có log Windows
```spl
index=* sourcetype=XmlWinEventLog
| stats count by index, source, host
```

---

## 1. Kerberoasting — EventID 4769 (TGS request)

Dấu hiệu: một account xin service ticket **RC4 (0x17)** cho nhiều **service account** trong thời gian ngắn
(hành vi của `GetUserSPNs -request`). Loại bỏ `krbtgt` và các máy (`*$`).

```spl
index=* sourcetype=XmlWinEventLog "<EventID>4769</EventID>"
| rex field=_raw "TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "ServiceName'>(?<ServiceName>[^<]+)"
| rex field=_raw "TicketEncryptionType'>(?<EncType>[^<]+)"
| stats count values(EncType) as EncType by TargetUserName, ServiceName
```

Phiên bản nhấn mạnh bất thường (một user roast nhiều SPN):
```spl
index=* sourcetype=XmlWinEventLog "<EventID>4769</EventID>"
| rex field=_raw "TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "ServiceName'>(?<ServiceName>[^<]+)"
| rex field=_raw "TicketEncryptionType'>(?<EncType>[^<]+)"
| search EncType="0x17" ServiceName!="krbtgt" ServiceName!="*$"
| bucket _time span=10m
| stats dc(ServiceName) as unique_spn values(ServiceName) as SPNs by TargetUserName, _time
| where unique_spn > 3
```

## 2. AS-REP Roasting — EventID 4768 (TGT request)

Dấu hiệu: TGT request với **Pre-Authentication Type = 0** (account có cờ `DONT_REQ_PREAUTH`),
thường kèm RC4. Account bình thường có PreAuthType = 2.

```spl
index=* sourcetype=XmlWinEventLog "<EventID>4768</EventID>" "PreAuthType'>0<"
| rex field=_raw "TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "IpAddress'>(?<IpAddress>[^<]+)"
| stats count min(_time) as first by TargetUserName, IpAddress
| convert ctime(first)
```

## 3. DCSync — EventID 4662 (replication rights)

Dấu hiệu CHẮC CHẮN NHẤT: một **user thường** (không phải DC, không `*$`) thực hiện thao tác
replication. Lọc theo GUID của extended right:
- `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` = DS-Replication-Get-Changes
- `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` = DS-Replication-Get-Changes-All
- `89e95b76-444d-4c62-991a-0facbeda640c` = Get-Changes-In-Filtered-Set

```spl
index=* sourcetype=XmlWinEventLog "<EventID>4662</EventID>"
   ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" OR "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")
| rex field=_raw "SubjectUserName'>(?<SubjectUserName>[^<]+)"
| search SubjectUserName!="*$"
| table _time, SubjectUserName
```
> Logic: chỉ Domain Controller mới có lý do hợp pháp để replicate. `*$` loại tài khoản máy DC ra,
> còn lại là user → gần như chắc chắn DCSync. Độ nhiễu rất thấp.

---

## 3b. ACL / DACL Abuse — EventID 5136 (Directory Object Modified)

> MITRE: T1484.001 (Domain Policy Modification) / T1222 (Permissions Modification).
> Cần bật audit: **DS Access → Audit Directory Service Changes (Success)**.

Dấu hiệu: một **user thường** (không `*$`) sửa `nTSecurityDescriptor` (DACL) của một object nhạy cảm —
domain root, OU, nhóm đặc quyền (Domain Admins) — để tự thêm quyền (WriteDacl, GenericAll, hoặc thẳng
quyền replication cho DCSync). Đây là nước đi điển hình của **bloodyAD / dacledit / PowerView**.

```spl
index=* sourcetype=XmlWinEventLog "<EventID>5136</EventID>"
| rex field=_raw "<Data Name='SubjectUserName'>(?<SubjectUserName>[^<]+)"
| rex field=_raw "<Data Name='ObjectDN'>(?<ObjectDN>[^<]+)"
| rex field=_raw "<Data Name='AttributeLDAPDisplayName'>(?<Attr>[^<]+)"
| search SubjectUserName!="*$" Attr="nTSecurityDescriptor"
| table _time, SubjectUserName, ObjectDN, Attr
```

### Xem nội dung cụ thể của DACL (SDDL cũ/mới để diff)

5136 ghi cả giá trị **trước** và **sau** khi sửa, dạng chuỗi SDDL, trong field `AttributeValue`.
`OperationType`: `%%14674` = **Value Added** (mới), `%%14675` = **Value Deleted** (cũ). Diff hai chuỗi → ra đúng ACE độc hại.

```spl
index=* sourcetype=XmlWinEventLog "<EventID>5136</EventID>"
| rex field=_raw "<Data Name='SubjectUserName'>(?<SubjectUserName>[^<]+)"
| rex field=_raw "<Data Name='ObjectDN'>(?<ObjectDN>[^<]+)"
| rex field=_raw "<Data Name='AttributeLDAPDisplayName'>(?<Attr>[^<]+)"
| rex field=_raw "<Data Name='OperationType'>(?<OperationType>[^<]+)"
| rex field=_raw "<Data Name='AttributeValue'>(?<SDDL>[^<]+)"
| search SubjectUserName!="*$" Attr="nTSecurityDescriptor"
| eval op=case(OperationType=="%%14674","Value Added", OperationType=="%%14675","Value Deleted")
| table _time, SubjectUserName, ObjectDN, op, SDDL
```
Nhắm thẳng ACE nguy hiểm: thêm `| search SDDL="*WD*"` (WriteDacl), `SDDL="*1131f6aa*"` (DCSync Get-Changes),
`SDDL="*GA*"` (GenericAll).

### Đọc SDDL nhanh
- Cấu trúc: `O:` owner `G:` group `D:` DACL `S:` SACL.
- Mỗi ACE: `(type;flags;rights;object_guid;inherit_guid;trustee)`.
- Rights đáng ngờ: `WD`=WriteDacl, `WO`=WriteOwner, `GA`=GenericAll, `CR`=ControlRight(extended), `WP`=WriteProperty, `CC/DC`=Create/Delete child.
- Trustee cuối ACE là SID/SID-RID — map RID về account để biết **ai** được cấp quyền.
- GUID DCSync trong SDDL: `1131f6aa-...`=Get-Changes, `1131f6ad-...`=Get-Changes-All, `89e95b76-...`=Get-Changes-In-Filtered-Set.

### Correlation vàng: ACL abuse → DCSync (cùng user, vài phút)

Pattern độ tin cậy rất cao, gần như không false positive — user sửa ACL domain rồi lập tức DCSync:

```spl
index=* sourcetype=XmlWinEventLog ("<EventID>5136</EventID>" OR "<EventID>4662</EventID>")
   ("nTSecurityDescriptor" OR "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" OR "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")
| rex field=_raw "<EventID>(?<EventCode>\d+)</EventID>"
| rex field=_raw "<Data Name='SubjectUserName'>(?<SubjectUserName>[^<]+)"
| search SubjectUserName!="*$"
| eval phase=if(EventCode=5136,"1-ACL_modified","2-DCSync")
| stats min(_time) as first max(_time) as last values(phase) as phases by SubjectUserName
| where mvcount(phases)>1
| convert ctime(first) ctime(last)
```

---

## 3c. GPO Abuse đúng nghĩa — sửa Group Policy Object (T1484.001)

> Khác với 3b: 3b sửa ACL của object; 3c sửa chính **nội dung một GPO** để nó tự đẩy cấu hình độc hại
> (immediate scheduled task, startup script, thêm user vào local admin) xuống mọi máy bị GPO áp.
> Công cụ điển hình: **SharpGPOAbuse, pyGPOAbuse**. Dấu vết nằm ở **2 nơi**: AD object + file SYSVOL.

### (a) Bật Computer-side extensions — EID 5136 trên `gPCMachineExtensionNames`

Khi attacker thêm một client-side extension (CSE) vào GPO (để task/script được thực thi), attribute
`gPCMachineExtensionNames` của GPO bị sửa. Các GUID CSE đáng ngờ:
- `827D319E-6EAC-11D2-A4EA-00C04F79F83A` = **Security CSE** (restricted groups / user rights — thêm local admin)
- `803E14A0-B4FB-11D0-A0D0-00A0C90F574B` = **Computer-side extension**
- `AADCED64-746C-4633-A97C-D61349046527` = **Scheduled Task CSE** (immediate task — RCE)

```spl
index=* sourcetype=XmlWinEventLog "<EventID>5136</EventID>" "gPCMachineExtensionNames"
| rex field=_raw "<Data Name='SubjectUserName'>(?<SubjectUserName>[^<]+)"
| rex field=_raw "<Data Name='ObjectDN'>(?<ObjectDN>[^<]+)"
| rex field=_raw "<Data Name='AttributeValue'>(?<ExtValue>[^<]+)"
| rex field=_raw "<Data Name='OperationType'>(?<OperationType>[^<]+)"
| search SubjectUserName!="*$"
| table _time, SubjectUserName, ObjectDN, OperationType, ExtValue
```
Nhắm thẳng các CSE nguy hiểm:
```spl
... "gPCMachineExtensionNames"
   ("827D319E-6EAC-11D2-A4EA-00C04F79F83A" OR "AADCED64-746C-4633-A97C-D61349046527")
```
> `ObjectDN` chứa PolicyGUID dạng `CN={GUID},CN=Policies,CN=System,DC=...` — đó là GPO bị sửa.
> User thường sửa attribute này = cờ đỏ; bình thường chỉ admin tier qua GPMC mới làm.

### (b) Sửa phiên bản GPO — EID 5136 trên `versionNumber`

Mỗi lần GPO đổi, `versionNumber` tăng. Một thay đổi versionNumber do **user thường** (không qua GPMC)
là dấu hiệu sửa GPO ngoài luồng:
```spl
index=* sourcetype=XmlWinEventLog "<EventID>5136</EventID>" "versionNumber"
| rex field=_raw "<Data Name='SubjectUserName'>(?<SubjectUserName>[^<]+)"
| rex field=_raw "<Data Name='ObjectDN'>(?<ObjectDN>[^<]+)"
| search SubjectUserName!="*$" ObjectDN="*CN=Policies*"
| table _time, SubjectUserName, ObjectDN
```

### (c) Ghi file trên SYSVOL — EID 5145 (Detailed File Share) / Sysmon 11

Nội dung GPO thực sự nằm ở file trên SYSVOL. Sửa GPO = ghi vào các file này:
- `GptTmpl.inf` — security settings (restricted groups, user rights) → thêm local admin.
  Đường dẫn: `...\SYSVOL\<domain>\Policies\{GUID}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf`
- `ScheduledTasks.xml` — immediate scheduled task → thực thi lệnh (RCE).
  Đường dẫn: `...\Policies\{GUID}\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml`
- `GPT.INI` — version file.

Qua network share (EID 5145, cần bật "Audit Detailed File Share"):
```spl
index=* sourcetype=XmlWinEventLog "<EventID>5145</EventID>"
   ("GptTmpl.inf" OR "ScheduledTasks.xml" OR "GPT.INI")
| rex field=_raw "<Data Name='SubjectUserName'>(?<SubjectUserName>[^<]+)"
| rex field=_raw "<Data Name='ShareName'>(?<ShareName>[^<]+)"
| rex field=_raw "<Data Name='RelativeTargetName'>(?<FileName>[^<]+)"
| rex field=_raw "<Data Name='IpAddress'>(?<IpAddress>[^<]+)"
| search SubjectUserName!="*$" ShareName="*SYSVOL*"
| table _time, SubjectUserName, IpAddress, ShareName, FileName
```

Qua Sysmon FileCreate (nếu DC có Sysmon, EID 11):
```spl
index=* sourcetype=XmlWinEventLog source="*Sysmon*" "<EventID>11</EventID>"
   ("GptTmpl.inf" OR "ScheduledTasks.xml")
| rex field=_raw "<Data Name='TargetFilename'>(?<TargetFilename>[^<]+)"
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)"
| table _time, Image, TargetFilename
```

### (d) Hệ quả thực thi — EID 4624/4688 hàng loạt sau khi GPO áp

GPO abuse khác ACL abuse ở chỗ nó **lan ra nhiều máy**. Sau khi GPO được refresh (`gpupdate` hoặc tự động
~90 phút), các máy bị áp sẽ: tạo scheduled task / chạy script → sinh 4688 (process create) đồng loạt trên
nhiều host, hoặc 4732 (thêm vào nhóm local admin). Tìm bất thường lan rộng:
```spl
index=* sourcetype=XmlWinEventLog "<EventID>4732</EventID>"
| rex field=_raw "<Data Name='TargetUserName'>(?<GroupName>[^<]+)"
| rex field=_raw "<Data Name='MemberSid'>(?<MemberSid>[^<]+)"
| search GroupName="Administrators"
| stats count values(MemberSid) as AddedMembers dc(host) as num_hosts by GroupName
```

> Tóm tắt phân biệt khi điều tra:
> - 5136 `nTSecurityDescriptor` → **ACL abuse** (mục 3b).
> - 5136 `gPCMachineExtensionNames` / `versionNumber` trên `CN=Policies` → **GPO abuse** (mục 3c).
> - Luôn kéo file SYSVOL (`GptTmpl.inf` / `ScheduledTasks.xml`) để xem GPO cấp *quyền gì cho ai*.
> - GPO abuse có **blast radius** (nhiều máy) — ưu tiên escalate khi GPO link tới OU chứa DC hoặc admin workstation.

---

## 4. Lateral Movement — EventID 4624 (network logon)

Dấu hiệu: logon **Type 3 (network)** của account đặc quyền (nhất là `Administrator`) từ IP lạ,
đặc biệt khi dùng cả Kerberos lẫn NTLM.

```spl
index=* sourcetype=XmlWinEventLog "<EventID>4624</EventID>"
| rex field=_raw "LogonType'>(?<LogonType>[^<]+)"
| rex field=_raw "TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "IpAddress'>(?<IpAddress>[^<]+)"
| rex field=_raw "AuthenticationPackageName'>(?<AuthPkg>[^<]+)"
| search LogonType=3 TargetUserName!="*$" TargetUserName!="ANONYMOUS LOGON" IpAddress!="-" IpAddress!="::1"
| stats count values(AuthPkg) as AuthPkg values(IpAddress) as SrcIP by TargetUserName
```

Kèm EID 4672 (đặc quyền cấp cho phiên — SeDebug, SeTcb...):
```spl
index=* sourcetype=XmlWinEventLog "<EventID>4672</EventID>"
| rex field=_raw "SubjectUserName'>(?<SubjectUserName>[^<]+)"
| search SubjectUserName!="*$"
| table _time, SubjectUserName
```

## 5. Golden Ticket — phát hiện gián tiếp

Golden Ticket rèn OFFLINE → **không sinh 4768** (TGT request). Dấu hiệu:

**(a) TGS (4769) mà không có TGT (4768) tương ứng cho account đó:**
```spl
index=* sourcetype=XmlWinEventLog ("<EventID>4768</EventID>" OR "<EventID>4769</EventID>")
| rex field=_raw "<EventID>(?<EventCode>\d+)"
| rex field=_raw "TargetUserName'>(?<TargetUserName>[^<]+)"
| eval acct=lower(replace(TargetUserName,"@.*",""))
| stats count(eval(EventCode=4768)) as tgt count(eval(EventCode=4769)) as tgs by acct
| where tgs>0 AND tgt=0
```

**(b) Encryption type lệch chuẩn** (domain dùng AES nhưng vé giả ký RC4), hoặc
**ticket lifetime bất thường** (ticketer mặc định 10 năm thay vì ~10 giờ).

> Lưu ý: nếu chỉ *rèn* vé mà chưa *dùng* thì không có dấu vết nào trên DC. Chỉ khi đem vé ra
> authenticate mới có cơ hội phát hiện.

## 6. PsExec — EventID 7045 (Service Install) + Sysmon

**Nhớ: 7045 nằm kênh System, phải dùng regex EventID (xem mục 0).**

```spl
index=* source="XmlWinEventLog:System"
| rex field=_raw "<EventID[^>]*>(?<EventCode>\d+)</EventID>"
| search EventCode=7045
| rex field=_raw "<Data Name='ServiceName'>(?<ServiceName>[^<]+)"
| rex field=_raw "<Data Name='ImagePath'>(?<ImagePath>[^<]+)"
| table _time, ServiceName, ImagePath
```

Phân biệt 2 biến thể:
- **impacket-psexec**: ServiceName + tên file **ngẫu nhiên**; ImagePath `%systemroot%\<8 ký tự>.exe`;
  shell là `C:\Windows\SysWOW64\cmd.exe` (32-bit).
- **Sysinternals PsExec**: ServiceName = **`PSEXESVC`**, file `PSEXESVC.exe` (cố định);
  shell là `C:\Windows\System32\cmd.exe` (64-bit).

Rule tổng quát phủ cả hai — service lạ chạy từ 1 exe nằm thẳng ở C:\Windows:
```spl
index=* source="XmlWinEventLog:System"
| rex field=_raw "<EventID[^>]*>(?<EventCode>\d+)</EventID>"
| search EventCode=7045
| rex field=_raw "<Data Name='ServiceName'>(?<ServiceName>[^<]+)"
| rex field=_raw "<Data Name='ImagePath'>(?<ImagePath>[^<]+)"
| search ImagePath="*systemroot*"
| table _time, ServiceName, ImagePath
```

**Sysmon EID 11 (FileCreate)** — file .exe thả vào C:\Windows, ghi bởi `System` (qua SMB từ xa):
```spl
index=* sourcetype=XmlWinEventLog source="*Sysmon*" "<EventID>11</EventID>"
| rex field=_raw "TargetFilename'>(?<TargetFilename>[^<]+)"
| rex field=_raw "Image'>(?<Image>[^<]+)"
| search TargetFilename="C:\\Windows\\*.exe" Image="System"
| table _time, TargetFilename, Image
```

## 7. Lệnh attacker chạy trong shell — Sysmon EID 1 (ProcessCreate)

**(a) Process con của file service psexec (file ngẫu nhiên / PSEXESVC):**
```spl
index=* sourcetype=XmlWinEventLog source="*Sysmon*" "<EventID>1</EventID>"
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)"
| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]+)"
| rex field=_raw "<Data Name='ParentImage'>(?<ParentImage>[^<]+)"
| search ParentImage="C:\\Windows\\*.exe" ParentImage!="*system32*" ParentImage!="*SysWOW64*"
| table _time, ParentImage, CommandLine
```

**(b) Lệnh con của cmd.exe (loại nhiễu Splunk/phần mềm hợp lệ):**
```spl
index=* sourcetype=XmlWinEventLog source="*Sysmon*" "<EventID>1</EventID>"
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)"
| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]+)"
| rex field=_raw "<Data Name='ParentImage'>(?<ParentImage>[^<]+)"
| search ParentImage="*\\cmd.exe" Image!="*SplunkUniversalForwarder*" CommandLine!="*Splunk*" CommandLine!="*btool*"
| table _time, CommandLine, ParentImage, Image
```

**(c) Theo PID/GUID — lấy trọn cây tiến trình một phiên:**
```spl
index=* sourcetype=XmlWinEventLog source="*Sysmon*" "<EventID>1</EventID>"
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)"
| rex field=_raw "<Data Name='ProcessId'>(?<PID>[^<]+)"
| rex field=_raw "<Data Name='ProcessGuid'>(?<PGUID>[^<]+)"
| rex field=_raw "<Data Name='ParentProcessId'>(?<PPID>[^<]+)"
| rex field=_raw "<Data Name='ParentProcessGuid'>(?<ParentProcessGuid>[^<]+)"
| rex field=_raw "<Data Name='ParentImage'>(?<ParentImage>[^<]+)"
| table _time, Image, PID, PGUID, ParentImage, PPID, ParentProcessGuid
```
> Pivot bằng **ProcessGuid** (duy nhất tuyệt đối), không dùng PID vì PID có thể bị tái sử dụng.
> Để lấy mọi lệnh con của một shell: lọc `ParentProcessGuid="{GUID-của-cmd.exe}"`.

> Hạn chế: EID 1 chỉ bắt lệnh TẠO PROCESS MỚI. Builtin của cmd (`cd`, `dir`, `echo`, `set`,
> `type`) KHÔNG sinh event. Muốn thấy trọn: bật PowerShell Script Block Logging (4104) /
> command-line auditing.

## 8. Cleanup (xóa dấu vết) — thường bị bỏ lỡ

Khi psexec thoát: **stop service → xóa service (DeleteKey) → xóa file .exe**.

**Stop service — EID 7036 (System):**
```spl
index=* source="XmlWinEventLog:System"
| rex field=_raw "<EventID[^>]*>(?<EventCode>\d+)</EventID>"
| search EventCode=7036
| rex field=_raw "<Data Name='param1'>(?<ServiceName>[^<]+)"
| rex field=_raw "<Data Name='param2'>(?<State>[^<]+)"
| table _time, ServiceName, State
```

**Xóa file — Sysmon EID 23 / 26 (FileDelete):**
```spl
index=* sourcetype=XmlWinEventLog source="*Sysmon*"
| rex field=_raw "<EventID[^>]*>(?<EventCode>\d+)</EventID>"
| search EventCode IN (23,26)
| rex field=_raw "<Data Name='TargetFilename'>(?<TargetFilename>[^<]+)"
| search TargetFilename="C:\\Windows\\*.exe"
| table _time, TargetFilename
```

**Xóa registry key service — Sysmon EID 12 (DeleteKey):**
```spl
index=* sourcetype=XmlWinEventLog source="*Sysmon*"
| rex field=_raw "<EventID[^>]*>(?<EventCode>\d+)</EventID>"
| search EventCode=12
| rex field=_raw "<Data Name='EventType'>(?<EventType>[^<]+)"
| rex field=_raw "<Data Name='TargetObject'>(?<TargetObject>[^<]+)"
| search EventType="DeleteKey" TargetObject="*\\Services\\*"
| table _time, EventType, TargetObject
```

> CẢNH BÁO về giám sát cleanup (bài học rút ra):
> - Windows KHÔNG sinh event riêng cho việc "xóa service" — chỉ thấy nếu Sysmon EID 12 DeleteKey
>   được include cho nhánh `\Services\`.
> - Sysmon phân biệt: xóa GIÁ TRỊ = `DeleteValue` (EID 12), xóa cả KEY = `DeleteKey` (EID 12),
>   nhưng FileDelete là EID 23/26 — tất cả đều PHẢI include rõ trong sysmonconfig.xml, không bật mặc định.
> - Nếu config Sysmon lọc hẹp (chỉ vài nhánh registry) thì cleanup của attacker VÔ HÌNH:
>   SIEM thấy toàn bộ deployment nhưng mù giai đoạn xóa dấu vết.

---

## 9. Catalog mở rộng: mỗi quyền/thao tác bị abuse → dấu vết + query

> **Khung tư duy (đọc trước):** mọi hành vi abuse một quyền trên AD để lại dấu vết theo 1 trong 2 nhóm:
> 1. **Event chuyên biệt họ 47xx** (Account Management) — khi là thao tác Windows có audit riêng
>    (tạo user, reset password, thêm vào nhóm...). Cần bật **Audit User/Computer/Security Group Management**.
> 2. **Event 5136 generic** trên một **attribute LDAP cụ thể** — khi là ghi trực tiếp vào thuộc tính object
>    (SPN, msDS-KeyCredentialLink, RBCD...). Cần bật **Audit Directory Service Changes**.
>
> → **Biết attribute nào bị ghi = biết attack gì.** Đó là chìa khóa điều tra nhóm này.
> Tất cả event dưới đây thuộc **kênh Security**, không có `Qualifiers` → match literal `"<EventID>xxxx</EventID>"` chạy tốt.

### Triage đầu tiên — mọi thao tác account management bởi non-machine account
Chạy cái này trước để lộ actor bất thường, rồi drill theo từng mục bên dưới:
```spl
index=* sourcetype=XmlWinEventLog
| rex field=_raw "<EventID>(?<EventCode>\d+)</EventID>"
| search EventCode IN (4720,4722,4723,4724,4725,4726,4728,4729,4732,4733,4738,4741,4742,4756,4765,4767,4781)
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| rex field=_raw "<Data Name='TargetUserName'>(?<Target>[^<]+)"
| search Actor!="*$"
| stats count values(Target) as Targets by EventCode, Actor
| sort EventCode
```

---

### A. Thao tác trên PASSWORD / CREDENTIAL

**A1. ForceChangePassword abuse — EID 4724** (reset password account khác, không cần biết pass cũ)
> BloodHound edge: `ForceChangePassword`. Công cụ: `net rpc password`, `bloodyAD set password`, PowerView.
```spl
index=* sourcetype=XmlWinEventLog "<EventID>4724</EventID>"
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| rex field=_raw "<Data Name='TargetUserName'>(?<Target>[^<]+)"
| search Actor!="*$"
| table _time, Actor, Target
```
> Cờ đỏ: Actor không phải helpdesk/admin tier, hoặc Actor reset pass của account đặc quyền hơn mình.

**A2. Đổi mật khẩu chính mình — EID 4723** (để so sánh / loại nhiễu; abuse hiếm khi dùng cái này).

**A3. Shadow Credentials — EID 5136 trên `msDS-KeyCredentialLink`**
> Ghi key credential vào victim → auth bằng PKINIT mà không cần pass. Công cụ: `Whisker`, `pyWhisker`, `certipy shadow`.
```spl
index=* sourcetype=XmlWinEventLog "<EventID>5136</EventID>" "msDS-KeyCredentialLink"
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| rex field=_raw "<Data Name='ObjectDN'>(?<Target>[^<]+)"
| rex field=_raw "<Data Name='OperationType'>(?<Op>[^<]+)"
| search Actor!="*$"
| table _time, Actor, Target, Op
```
> Gần như không có hoạt động hợp lệ nào ghi attribute này (trừ Windows Hello/ADCS) → tín hiệu rất mạnh.

---

### B. GROUP MEMBERSHIP (tự thêm vào nhóm đặc quyền)

**B1–B3. Thêm member vào nhóm — EID 4728 / 4732 / 4756**
- `4728` = thêm vào **global group** (Domain Admins, Enterprise Admins...)
- `4732` = thêm vào **local group** (Administrators trên 1 máy)
- `4756` = thêm vào **universal group**
> BloodHound edge: `AddMember` / `GenericWrite` trên group. Xóa member tương ứng: 4729/4733/4757.
```spl
index=* sourcetype=XmlWinEventLog
| rex field=_raw "<EventID>(?<EventCode>\d+)</EventID>"
| search EventCode IN (4728,4732,4756)
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| rex field=_raw "<Data Name='TargetUserName'>(?<GroupName>[^<]+)"
| rex field=_raw "<Data Name='MemberSid'>(?<MemberSid>[^<]+)"
| search Actor!="*$"
| table _time, EventCode, Actor, GroupName, MemberSid
```
> Cờ đỏ: thêm người vào Domain Admins/Enterprise Admins/Administrators bởi account không phải admin tier.
> Kèm `5136` trên attribute `member` của group để thấy ở tầng directory.

---

### C. ACCOUNT STATE / USERACCOUNTCONTROL (UAC)

**C1. Tạo / xóa / bật / tắt / đổi tên account**
- `4720` tạo user · `4726` xóa · `4722` bật · `4725` tắt · `4781` đổi tên account
```spl
index=* sourcetype=XmlWinEventLog
| rex field=_raw "<EventID>(?<EventCode>\d+)</EventID>"
| search EventCode IN (4720,4722,4725,4726,4781)
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| rex field=_raw "<Data Name='TargetUserName'>(?<Target>[^<]+)"
| search Actor!="*$"
| table _time, EventCode, Actor, Target
```

**C2. Sửa UAC — EID 4738 (user) / 4742 (computer)** → nền của nhiều kỹ thuật:
- Bật `DONT_REQ_PREAUTH` → mở đường **AS-REP Roasting** (targeted).
- Bật `PASSWD_NOTREQD` → account chấp nhận mật khẩu rỗng.
- Bật `TRUSTED_FOR_DELEGATION` → **unconstrained delegation** (xem mục D).
```spl
index=* sourcetype=XmlWinEventLog
| rex field=_raw "<EventID>(?<EventCode>\d+)</EventID>"
| search EventCode IN (4738,4742)
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| rex field=_raw "<Data Name='TargetUserName'>(?<Target>[^<]+)"
| search Actor!="*$"
| table _time, EventCode, Actor, Target, _raw
```
> Mức attribute chính xác hơn: dùng `5136` trên `userAccountControl`:
```spl
index=* sourcetype=XmlWinEventLog "<EventID>5136</EventID>" "userAccountControl"
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| rex field=_raw "<Data Name='ObjectDN'>(?<Target>[^<]+)"
| rex field=_raw "<Data Name='AttributeValue'>(?<UAC>[^<]+)"
| search Actor!="*$"
| table _time, Actor, Target, UAC
```
> Giải mã UAC hay gặp: `0x400000`(4194304)=DONT_REQ_PREAUTH · `0x20`(32)=PASSWD_NOTREQD ·
> `0x80000`(524288)=TRUSTED_FOR_DELEGATION · `0x1000000`=TRUSTED_TO_AUTH_FOR_DELEGATION.

---

### D. DELEGATION ABUSE (rất mạnh, dẫn tới mạo danh)

**D1. RBCD (Resource-Based Constrained Delegation) — EID 5136 trên `msDS-AllowedToActOnBehalfOfOtherIdentity`**
> Ghi attribute này lên computer đích → account/computer attacker kiểm soát được phép mạo danh bất kỳ user
> tới máy đó (kể cả Administrator). Công cụ: `rbcd.py`, `bloodyAD`, PowerView. **Ưu tiên cao.**
```spl
index=* sourcetype=XmlWinEventLog "<EventID>5136</EventID>" "msDS-AllowedToActOnBehalfOfOtherIdentity"
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| rex field=_raw "<Data Name='ObjectDN'>(?<TargetComputer>[^<]+)"
| rex field=_raw "<Data Name='OperationType'>(?<Op>[^<]+)"
| search Actor!="*$"
| table _time, Actor, TargetComputer, Op
```

**D2. Constrained delegation — EID 5136 trên `msDS-AllowedToDelegateTo`** (thêm SPN đích để mạo danh tới service đó).
```spl
index=* sourcetype=XmlWinEventLog "<EventID>5136</EventID>" "msDS-AllowedToDelegateTo"
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| rex field=_raw "<Data Name='ObjectDN'>(?<Target>[^<]+)"
| search Actor!="*$" | table _time, Actor, Target
```

**D3. Unconstrained delegation** → qua UAC flag `TRUSTED_FOR_DELEGATION` (xem C2).

**D4. Thêm computer account (lạm dụng MachineAccountQuota) — EID 4741** (computer account created).
> Thường là bước chuẩn bị cho RBCD: attacker tạo 1 computer account mình kiểm soát.
```spl
index=* sourcetype=XmlWinEventLog "<EventID>4741</EventID>"
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| rex field=_raw "<Data Name='TargetUserName'>(?<NewComputer>[^<]+)"
| search Actor!="*$"
| table _time, Actor, NewComputer
```
> Cờ đỏ: computer account tạo bởi **user thường** (không phải admin/qua tiến trình join domain hợp lệ).

---

### E. TARGETED ROASTING (ghi attribute để biến victim thành mục tiêu roast)

**E1. Targeted Kerberoasting — EID 5136 trên `servicePrincipalName`**
> GenericWrite trên user → gán tạm 1 SPN → kerberoast user đó → xóa SPN. Xuất hiện cặp Added/Deleted gần nhau.
```spl
index=* sourcetype=XmlWinEventLog "<EventID>5136</EventID>" "servicePrincipalName"
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| rex field=_raw "<Data Name='ObjectDN'>(?<Target>[^<]+)"
| rex field=_raw "<Data Name='OperationType'>(?<Op>[^<]+)"
| rex field=_raw "<Data Name='AttributeValue'>(?<SPN>[^<]+)"
| search Actor!="*$"
| table _time, Actor, Target, Op, SPN
```
> Correlation mạnh: 5136 thêm SPN cho user → ngay sau đó 4769 (TGS request) cho chính user đó (mục 1).

**E2. Targeted AS-REP Roasting** → bật DONT_REQ_PREAUTH qua UAC (mục C2), rồi 4768 PreAuth=0 (mục 2).

---

### F. SID HISTORY INJECTION — EID 4765 / 4766 / 5136 trên `sIDHistory`
> Nhồi SID của nhóm đặc quyền (vd Domain Admins RID 512) vào account kiểm soát → có quyền ngay mà không cần là member.
- `4765` = SID History **được thêm** vào account · `4766` = **thất bại** khi thêm.
```spl
index=* sourcetype=XmlWinEventLog
| rex field=_raw "<EventID>(?<EventCode>\d+)</EventID>"
| search EventCode IN (4765,4766)
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| rex field=_raw "<Data Name='TargetUserName'>(?<Target>[^<]+)"
| table _time, EventCode, Actor, Target
```
> Hoặc ở tầng directory: `"<EventID>5136</EventID>" "sIDHistory"`.

---

### G. PERSISTENCE QUA AdminSDHolder — EID 5136 `nTSecurityDescriptor` trên `CN=AdminSDHolder`
> Sửa ACL của object AdminSDHolder → tiến trình SDProp (chạy ~60 phút/lần) tự đóng dấu ACL đó lên MỌI nhóm
> được bảo vệ (Domain Admins...). Backdoor quyền bền vững, khó dọn.
```spl
index=* sourcetype=XmlWinEventLog "<EventID>5136</EventID>" "AdminSDHolder"
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| rex field=_raw "<Data Name='ObjectDN'>(?<Target>[^<]+)"
| search Actor!="*$"
| table _time, Actor, Target
```

### H. LAPS password read — EID 4662 đọc property `ms-Mcs-AdmPwd`
> Đọc mật khẩu local admin do LAPS quản lý. Cần bật audit object access trên attribute.
```spl
index=* sourcetype=XmlWinEventLog "<EventID>4662</EventID>" "ms-Mcs-AdmPwd"
| rex field=_raw "<Data Name='SubjectUserName'>(?<Actor>[^<]+)"
| search Actor!="*$" | table _time, Actor
```

---

### I. CREDENTIAL ACCESS thô (spray / brute / lockout)
- `4625` = logon thất bại (NTLM/interactive) · `4771` = Kerberos pre-auth thất bại (code `0x18` = sai pass) ·
  `4740` = account bị khóa · `4767` = account được mở khóa.
```spl
index=* sourcetype=XmlWinEventLog
| rex field=_raw "<EventID>(?<EventCode>\d+)</EventID>"
| search EventCode IN (4625,4771)
| rex field=_raw "<Data Name='TargetUserName'>(?<Target>[^<]+)"
| rex field=_raw "<Data Name='IpAddress'>(?<IpAddress>[^<]+)"
| bucket _time span=5m
| stats dc(Target) as users_targeted count by IpAddress, _time
| where users_targeted > 5
```
> `dc(Target) > 5` trong 5 phút từ 1 IP = **password spraying** (1 pass thử nhiều user). Đảo lại
> `count by Target` cao từ 1 IP = **brute force** (nhiều pass 1 user).

---

### Bảng tra nhanh: abuse primitive → event → attribute

| Abuse primitive | Event | Attribute (nếu 5136) | BloodHound edge |
|---|---|---|---|
| Reset pass account khác | 4724 | — | ForceChangePassword |
| Shadow Credentials | 5136 | msDS-KeyCredentialLink | GenericWrite/AllExtendedRights |
| Thêm vào nhóm đặc quyền | 4728/4732/4756 | member | AddMember/GenericWrite |
| Bật DONT_REQ_PREAUTH (ASREP) | 4738 | userAccountControl | GenericWrite |
| Targeted Kerberoast | 5136 | servicePrincipalName | GenericWrite |
| RBCD | 5136 | msDS-AllowedToActOnBehalfOfOtherIdentity | GenericWrite/GenericAll trên computer |
| Constrained delegation | 5136 | msDS-AllowedToDelegateTo | — |
| Unconstrained delegation | 4742 | userAccountControl | WriteAccountRestrictions |
| Thêm computer (RBCD prep) | 4741 | — | MachineAccountQuota |
| SID History injection | 4765/4766 | sIDHistory | — |
| WriteDacl/WriteOwner | 5136 | nTSecurityDescriptor | WriteDacl/WriteOwner/Owns |
| AdminSDHolder persistence | 5136 | nTSecurityDescriptor (AdminSDHolder) | — |
| DCSync | 4662 | (replication GUID) | DCSync/GetChanges |
| LAPS read | 4662 | ms-Mcs-AdmPwd | ReadLAPSPassword |

> Lưu ý audit: nhóm 47xx cần **Audit User/Computer Account Management + Security Group Management**;
> nhóm 5136 cần **Audit Directory Service Changes**; 4662 cần **Audit Directory Service Access** +
> SACL phù hợp trên object/attribute. Thiếu audit → event không sinh, không phải "không bị tấn công".

---

## Bảng tổng hợp nhanh (chain → EventID → kênh)

| Giai đoạn | Kỹ thuật | EventID | Kênh | Dấu hiệu khóa |
|---|---|---|---|---|
| Credential Access | Kerberoasting | 4769 | Security | RC4 (0x17) cho nhiều SPN |
| Credential Access | AS-REP Roasting | 4768 | Security | PreAuthType = 0 |
| Privilege Escalation | ACL/DACL abuse | 5136 | Security | user thường sửa nTSecurityDescriptor object nhạy cảm |
| Privilege Escalation | GPO abuse | 5136 + 5145 | Security | gPCMachineExtensionNames trên CN=Policies + ghi GptTmpl.inf/ScheduledTasks.xml trên SYSVOL |
| Domain Dominance | DCSync | 4662 | Security | user thường + replication GUID |
| Lateral Movement | PtH / ticket | 4624/4672 | Security | Type 3 account đặc quyền từ IP lạ |
| Persistence | Golden Ticket | (4769 thiếu 4768) | Security | TGS không có TGT; etype/lifetime lệch |
| Execution | PsExec | 7045 | System | service lạ, ImagePath ở C:\Windows |
| Execution | PsExec file | Sysmon 11 | Sysmon | .exe ở C:\Windows ghi bởi System |
| Execution | Lệnh shell | Sysmon 1 | Sysmon | con của cmd.exe dưới SYSTEM trên DC |
| Defense Evasion | Cleanup | Sysmon 23/26, 12 | Sysmon | xóa file + DeleteKey Services |

## MITRE ATT&CK mapping

| Kỹ thuật | ID |
|---|---|
| Kerberoasting | T1558.003 |
| AS-REP Roasting | T1558.004 |
| ACL/DACL abuse | T1222 / T1098 |
| GPO abuse (Group Policy Modification) | T1484.001 |
| DCSync | T1003.006 |
| Pass-the-Hash | T1550.002 |
| Golden Ticket | T1558.001 |
| PsExec / Service Exec | T1569.002 / T1021.002 |
| Indicator Removal (cleanup) | T1070.004 (file), T1070.009 |

---

## Checklist khi bắt đầu điều tra

1. Đặt Time range đúng (thường **All time** khi điều tra sự kiện quá khứ — lab hay sai ở đây).
2. Xác định `index` và `sourcetype` thật (`XmlWinEventLog` hay `WinEventLog:Security`?).
3. Kiểm tra DC đã forward đủ 3 kênh chưa: **Security + System + Sysmon** (thiếu System → mất 7045/7036).
4. Chạy query đếm EventID (mục 0) để biết có dữ liệu không trước khi đào sâu.
5. Đi theo chain: 4769/4768 → 4662 → 4624 → 7045/Sysmon 11 → Sysmon 1 → cleanup.
6. Pivot bằng ProcessGuid và mốc thời gian để dựng lại timeline.
