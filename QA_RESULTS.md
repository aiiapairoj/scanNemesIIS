# QA results | 18 Dec 2026

## Verified in authoring environment
- Source verification: Microsoft December 8 .NET update table and Microsoft Threat Intelligence IOC data dated December 15.
- Static data check: 9 unique OS/.NET mapping rows; four valid 64-hex SHA256 values; five domain and two IP indicators.
- Static Nmap configuration check: fixed private scope .1–.254, selected TCP ports only, constrained rate, no vuln/exploit scripts.
- Template XLSX export validated: five worksheets, 254 unique IPs, initial risk UNKNOWN, summary count 254, no formula errors.
- Visual render reviewed for all five worksheet views; saved workbook style and XML element-order checks passed.

## Not executed / release conditions
- No actual network scan against 192.168.3.0/24 was executed from this environment.
- PowerShell 5.1, Nmap, Windows Server cmdlets and Excel COM runtime were not present in Linux; syntax/runtime integration is not independently executed.
- Pilot on authorized test VLAN / Windows Server before use, confirming successful XML import, application-pool inspection, KB and reboot evidence, IOC and error paths, output CSV/XLSX, expected 254 row coverage, and no changes to audited host.
- Verify KB supersedence separately. Confirm patch and incident recovery via enterprise update/EDR tools.
