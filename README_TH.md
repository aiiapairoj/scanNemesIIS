# BUGpairoj NemesIIS Security Audit 360
## CVE-2026-142748 | v1.0 | 18 ธันวาคม 2569

**ขอบเขต:** 192.168.3.0/24 (.1–.254), การตรวจเชิงป้องกันแบบ read-only, ไม่ใช้ exploit, ไม่ทดสอบ login, ไม่เปลี่ยน registry/firewall/IIS, ไม่ติดตั้ง patch ไม่ restart ไม่ลบหลักฐาน และไม่เชื่อมต่อ infrastructure ที่อยู่ใน IOC list

## 1. ข้อมูลช่องโหว่และการตัดสินใจ

Microsoft ยืนยันช่องโหว่ RCE ใน ASP.NET บน .NET Framework 3.5/4.x; patch เผยแพร่ 8 ธันวาคม 2026 และ Microsoft รายงาน worm วันที่ 15 ธันวาคม 2026. ASP.NET Core/.NET 5+ ไม่ได้รับผลจาก CVE นี้โดยตรง แต่ต้องตรวจ classic apps อื่นบน IIS เครื่องเดียวกันด้วย. Microsoft แนะนำ .NET update สำหรับ CVE นี้ พร้อม Windows OOB update สำหรับ CVE-2026-105519 และ full server reboot. ชุดนี้จัดการ patch matrix เฉพาะ CVE-2026-142748; การตรวจ CVE อื่นต้องทำแยกตาม MSRC และ Windows update catalog.

## 2. เตรียมเครื่อง

- หนังสืออนุญาตทดสอบเครือข่ายและ maintenance window; แจ้ง SOC/NOC ให้ทราบ
- Windows PowerShell 5.1 แบบ 64-bit (Run as Administrator สำหรับ host audit)
- Nmap for Windows จาก https://nmap.org/download.html และตรวจว่า nmap.exe อยู่ใน PATH
- Desktop Microsoft Excel สำหรับสร้าง XLSX อัตโนมัติจากรายงาน; ถ้าไม่มี ใช้ CSV UTF-8 BOM
- เก็บโฟลเดอร์ Evidence และ Reports ในพื้นที่จำกัดสิทธิ์; อย่าส่งออกนอกองค์กรโดยไม่อนุญาต
- สำรวจรายการ IIS endpoints, reverse proxy, Windows hosts และ custom ports จาก CMDB เพิ่มเติม
- ตรวจไฟล์ด้วย Get-FileHash และ review source ก่อนอนุญาตรันตาม execution policy องค์กร (ไม่จำเป็นต้องปิด policy)

## 3. วิธีใช้งาน

แตก ZIP แล้วเปิด PowerShell ในโฟลเดอร์ kit ที่ได้รับอนุมัติ

### A. Nmap network discovery (จากเครื่อง audit)
```powershell
.\01-NetworkAudit.ps1 -Authorized
```
หากต้องการเรียก Nmap CLI โดยตรงบนเครื่องที่ได้รับอนุญาต (สร้างโฟลเดอร์ Evidence ก่อน):

```powershell
nmap -n -Pn -sT -sV --version-light -T2 --max-rate 50 --max-retries 2 --host-timeout 90s -p 80,88,443,8000,8080,8443,8888,5985,5986 -oA Evidence/nmap-manual 192.168.1.1-254
```

ตรวจ TCP 80, 88, 443, 8000, 8080, 8443, 8888, 5985, 5986 ด้วย TCP connect และ service detection แบบ light. จำกัด scope/rate. XML/Nmap logs เก็บใน Evidence.
-Pn แปลว่า Nmap ข้าม discovery ไม่ใช่หลักฐานว่า IP ทุกตัวเปิดเครื่อง. ไม่ตรวจ UDP หรือพอร์ตนอก allowlist. Nmap อาจเห็น reverse proxy, banner ที่ซ่อน/ปลอม หรือ service ที่ไม่ใช่ IIS. Scan เป็นการเชื่อม TCP/การทดสอบบริการทั่วไป ไม่ใช่ zero-impact และต้องทำในช่วงอนุมัติ.

### B. PowerShell host audit (รันในแต่ละ Windows/IIS Server ที่ได้รับอนุญาต)
คัดลอกทั้ง kit ผ่านช่องทางจัดการเครื่องที่องค์กรอนุมัติ แล้วรัน PowerShell 64-bit แบบ elevated:
```powershell
.\02-HostAudit.ps1
# ถ้ามี Sysmon และต้องการตรวจย้อนหลัง (สูงสุด 20,000 process events)
.\02-HostAudit.ps1 -IncludeSysmon -LookbackDays 30
# เพิ่ม directory ที่ได้รับอนุญาต (ตรวจ known filenames โดยตรง ไม่ recursive)
.\02-HostAudit.ps1 -ExtraFileRoots 'D:\WebApps','D:\Staging' -IncludeSysmon
```
คัดลอก host-*.json กลับ Evidence ของเครื่อง audit. ต้องรวบรวมทุก Windows host ใน CMDB ไม่เฉพาะ IP ที่ Nmap เห็น IIS. สคริปต์ไม่เปิด WinRM, ไม่เปลี่ยน TrustedHosts, ไม่ brute-force และไม่กระจายคำสั่ง remote อัตโนมัติ. ใช้เครื่องมือบริหารองค์กรที่มีอยู่เพื่อรัน local collector หลายเครื่องได้ตามนโยบาย.
หลักฐาน: OS build, IIS, IIS feature/app pool/binding, .NET 3.5/4.x release, QFE/CBS installed exact KB, boot time, pending reboot, SHA256 จากชื่อไฟล์ที่ระบุ, DNS cache/TCP snapshots, process ancestry และ Sysmon (เลือกได้).
ไม่ส่งออก machineKeys, connection strings, เนื้อหา event log หรือ command lines. ผลเป็น snapshot ไม่ใช่ forensic image.

### C. สร้าง Excel
```powershell
.\03-BuildExcelReport.ps1
# ระบุ XML ที่ต้องการอย่างชัดเจน (แนะนำเมื่อมีหลายรอบ)
.\03-BuildExcelReport.ps1 -NmapXml '.\Evidence\nmap-YYYYMMDD-HHMMSS.xml'
# ไม่มี Microsoft Excel
.\03-BuildExcelReport.ps1 -CsvOnly
```
ไฟล์ผลลัพธ์ใน Reports: AssetAudit, IOCFindings, Summary, Coverage CSV และ .xlsx (เมื่อ Excel desktop ทำงานได้). เลือก XML ล่าสุดตามเวลาไฟล์หากไม่ระบุ; เลือก host evidence ล่าสุดตาม CollectedAt ต่อ IP. ตรวจว่า timestamp และ host identity เป็นรอบเดียวกัน โดยเฉพาะ DHCP หรือ IP ซ้ำ. ชุดรายงานเริ่มต้น .xlsx ที่แนบเป็น template เท่านั้น ไม่ใช่ผลสแกนจริง.
เปิด Excel > Data > From Text/CSV หากใช้ CSV; เลือก UTF-8 และประเภทคอลัมน์ข้อความ. อย่าเปิด raw data ที่ไม่น่าเชื่อถือเป็นสูตร.

## 4. Patch verification

PatchMatrix.csv ใช้รายการ .NET-specific KB จาก Microsoft วันที่ 8 ธ.ค. 2026 สำหรับ Windows Server 2016 (build 14393), 2019 (17763), 2022 (20348), 2025 (26100). ไม่ใช้ KB offering/umbrella เป็นเครื่องยืนยัน. Mapping มีขอบเขตจำกัด ไม่ครอบคลุม client OS, ESU ทุกชุด, newer/OOB/superseding updates หรือ vendor-specific embedded apps. กรณี Server 2016 ที่มี .NET 3.5 + 4.8 ต้องประเมินทั้งชุดที่เกี่ยวข้อง (สคริปต์ตั้งแบบอนุรักษ์นิยม). Cross-check Microsoft Product/KB, CBS package identity, Defender Vulnerability Management หรือ WSUS/ConfigMgr และยืนยัน compatible superseding updates. KB absent ไม่ได้แปลว่า vulnerable แน่นอน; status คือ Not verified. Exact KB verified ไม่ได้แปลว่าปลอดภัยเมื่อยังต้อง reboot หรือเกิด compromise ก่อน patch.
InstalledOn จาก QFE มักมีเพียงวันที่; script จะให้ reboot verified เฉพาะเมื่อ boot date หลังวันติดตั้งล่าสุด ไม่สรุปกรณีวันเดียวกัน. ยืนยัน timestamp ที่แม่นยำด้วย servicing records.
ตรวจ Windows OOB CVE-2026-105519 และ HTTP.sys CVE-2026-145705 แยกต่างหาก; สคริปต์นี้ไม่อ้างว่าครอบคลุมสอง CVE นั้น.

## 5. Risk level (audit triage, ไม่ใช่ CVSS)

| Risk | เงื่อนไข | การตอบสนอง |
|---|---|---|
| CRITICAL | SHA256 ตรง IOC ที่เผยแพร่ | แจ้ง SOC, แยกด้วย IR procedure, รักษาหลักฐาน และตรวจ scope |
| HIGH | IOC domain/IP/behavior hit หรือ IIS ตรวจพบแต่ patch/reboot ยังไม่ยืนยัน หรือ Nmap พบ IIS candidate โดยยังไม่ตรวจ host | ตรวจสอบเร่งด่วน, ลด exposure ตาม change process, ตรวจ patch + reboot + EDR |
| MEDIUM | IIS พบ แต่ต้องตรวจ exposure/compromise และความครบถ้วน | ยืนยันแหล่ง evidence, applications, logs, patch และ reboot |
| LOW | IIS ไม่พบและหลักฐานการตรวจที่ขอครบ โดยไม่มี IOC | ความเสี่ยงที่สังเกตได้ต่ำลง ไม่ใช่การรับรอง clean |
| UNKNOWN | ไม่มี evidence หรือประเมินไม่ได้ | รวบรวม host data และตรวจ asset inventory |

IOC hit domain/IP/behavior เป็น lead ไม่ใช่หลักฐานยืนยัน compromise โดยลำพัง. Hash exact match มีความสำคัญสูง. ไม่พบ IOC ใน checks แบบจำกัดไม่ใช่เครื่องยืนยันว่าไม่มี compromise. DNS cache และ TCP เป็น snapshot; รายชื่อ IOC อาจเปลี่ยน; file checks ไม่ recursive. Sysmon event cap/retention อาจไม่ครอบคลุมช่วงที่ต้องการ. ควร hunt IIS/WAF/reverse-proxy/EDR/SIEM ย้อนหลังอย่างน้อย 8 ธ.ค. 2026 และก่อนหน้านั้นตามหลักฐานที่มี โดยใช้ vendor guidance. ตรวจ suspicious IIS child processes, webshells, persistence, credential exposure และ ASP.NET machineKey exposure ภายใต้ IR process. หากสงสัย compromise อย่าเพิ่งลบไฟล์หรือทำลาย volatile evidence; ดำเนินการ isolation, evidence preservation, recovery, key/credential rotation ตามแผนอนุมัติ. Patching ไม่ได้กำจัด persistence เดิม.

## 6. แหล่งอ้างอิง (ตรวจสอบ 18 ธ.ค. 2026)
- Microsoft Learn: https://learn.microsoft.com/dotnet/framework/release-notes/2026/12-08-december-cumulative-update
- Microsoft Threat Intelligence (15 ธ.ค. update, hash/domain/IP IOC): https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
- NCSC-NL: https://www.ncsc.nl/en/alerts/case-microsoft-net-framework-nemesiis
- MSRC: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748

## 7. ข้อจำกัด QA
ชุดสคริปต์เป็น read-only baseline ที่จัดทำไว้ให้ทดสอบก่อนใช้จริง. ไม่มีการสแกนเครือข่ายของผู้ใช้จากสภาพแวดล้อมจัดทำไฟล์นี้. ไม่มี Windows PowerShell, Nmap หรือ desktop Excel ใน Linux authoring environment จึงยังไม่ได้รัน end-to-end บน Windows; ต้องทดสอบ lab/เครื่อง pilot ก่อน production. Excel template สร้างโดยไม่แต่งผลจริง.

by BUGpairoj
